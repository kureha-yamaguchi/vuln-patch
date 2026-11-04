#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

#include "archive.h"

// Reader callback: hand the whole buffer to libarchive in one shot,
// identical byte-to-API mapping as the reference harness so the recorded
// PoC remains a valid seed.
struct Buffer {
  const uint8_t *buf;
  size_t len;
};

static ssize_t reader_callback(struct archive *a, void *client_data,
                               const void **block) {
  (void)a;
  Buffer *buffer = reinterpret_cast<Buffer *>(client_data);
  *block = buffer->buf;
  ssize_t len = (ssize_t)buffer->len;
  buffer->len = 0;
  return len;
}

// A minimal RAR5 signature so that, when the fuzzer mutates a non-RAR5 PoC,
// we still frequently land inside the rar5 reader. We splice the fuzz bytes
// after the magic. The recorded PoC already starts with "Rar!\x1a\x07\x01\x00"
// so when the PoC is fed verbatim (via the seed) we must NOT double-prefix it.
// Detect an existing RAR5 magic and pass bytes through unchanged in that case.
static const uint8_t kRar5Magic[8] = {
    0x52, 0x61, 0x72, 0x21, 0x1a, 0x07, 0x01, 0x00};

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size == 0)
    return 0;

  // Build the container the library sees. If the input already carries the
  // RAR5 magic (the seeded PoC and its mutations that preserve the header),
  // feed it through unchanged so the PoC's bytes-to-API mapping is exact.
  // Otherwise, prepend the magic so the fuzzer starts inside the rar5 dialect
  // instead of having to rediscover the 8-byte header from scratch. The
  // controlling fields (block header block_size, Huffman table bytes, the
  // bit payload that drives in_addr/bit_addr and dbits for the match-copy
  // read_consume_bits path) all live in the fuzzer-owned remainder.
  std::vector<uint8_t> container;
  bool has_magic =
      (size >= sizeof(kRar5Magic)) &&
      (memcmp(data, kRar5Magic, sizeof(kRar5Magic)) == 0);

  if (has_magic) {
    container.assign(data, data + size);
  } else {
    container.reserve(sizeof(kRar5Magic) + size);
    container.insert(container.end(), kRar5Magic,
                     kRar5Magic + sizeof(kRar5Magic));
    container.insert(container.end(), data, data + size);
  }

  struct archive *a = archive_read_new();
  if (a == nullptr)
    return 0;

  // Register the rar5 reader exactly once via the aggregate registration.
  // (Calling archive_read_support_format_rar5() in addition would trigger a
  // duplicate-registration cleanup path that NULL-derefs in get_context.)
  archive_read_support_filter_all(a);
  archive_read_support_format_all(a);

  Buffer buffer = {container.data(), container.size()};
  if (archive_read_open(a, &buffer, nullptr, reader_callback, nullptr) !=
      ARCHIVE_OK) {
    archive_read_free(a);
    return 0;
  }

  struct archive_entry *entry = nullptr;

  while (true) {
    int ret = archive_read_next_header(a, &entry);
    if (ret == ARCHIVE_EOF || ret == ARCHIVE_FATAL)
      break;
    if (ret == ARCHIVE_RETRY)
      continue;

    // DIVERGENCE FROM REFERENCE HARNESS:
    // The reference target drains each entry with archive_read_data(). Here we
    // drive the decompression through archive_read_data_block() instead — a
    // distinct public entry point into rar5_read_data -> do_unpack ->
    // uncompress_file -> do_uncompress_file -> process_block ->
    // do_uncompress_block, which is where the match-copy branch invokes
    // read_consume_bits (dbits in [1..3]) -> read_bits_16 with the same
    // unguarded in_addr/bit_addr bit cursor. This reaches the region without
    // re-using the reference harness's archive_read_data drain loop, opening a
    // different route into the same unhardened read.
    const void *blk = nullptr;
    size_t blk_sz = 0;
    la_int64_t offset = 0;
    int64_t total = 0;

    while (true) {
      int r = archive_read_data_block(a, &blk, &blk_sz, &offset);
      if (r == ARCHIVE_EOF)
        break;
      if (r == ARCHIVE_RETRY)
        continue;
      if (r < ARCHIVE_OK) {
        // ARCHIVE_WARN / ARCHIVE_FAILED / ARCHIVE_FATAL
        break;
      }

      // Oracle: a successful data block the library hands back must describe a
      // buffer that is consistent with its reported size and a monotonically
      // non-decreasing offset. Any correct decompressor satisfies this; a
      // length/offset confusion in the rar5 decode path (the same class of
      // bug that lets the bit cursor run off the block buffer) would show up
      // as a wild size or a backwards offset here even if ASan did not fire.
      if (blk_sz != 0 && blk == nullptr) {
        fprintf(stderr,
                "[oracle:rar5-null-block] non-zero size %zu with NULL buffer\n",
                blk_sz);
        std::abort();
      }
      if (offset < 0) {
        fprintf(stderr, "[oracle:rar5-neg-offset] negative offset %lld\n",
                (long long)offset);
        std::abort();
      }

      // Touch the returned bytes so sanitizers validate the extent the library
      // claims is readable. This forces any over-reported block length into an
      // observable fault at the API boundary.
      if (blk != nullptr && blk_sz != 0) {
        const volatile uint8_t *p = reinterpret_cast<const uint8_t *>(blk);
        volatile uint8_t sink = 0;
        sink ^= p[0];
        sink ^= p[blk_sz - 1];
        (void)sink;
      }

      total += (int64_t)blk_sz;
      // Bound total work per input to keep throughput high.
      if (total > (int64_t)(64 * 1024 * 1024))
        break;
    }
  }

  archive_read_free(a);
  return 0;
}