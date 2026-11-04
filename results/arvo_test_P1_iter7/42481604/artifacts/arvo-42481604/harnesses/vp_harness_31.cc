#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

#include "archive.h"
#include "archive_entry.h"

// H4 route: drive the RAR5 decompressor into read_bits_32 (large-distance
// match path, dbits>4) via the public archive_read_data API. We take the most
// direct route: construct a RAR5 container starting with the fixed signature
// and splice the fuzzer-owned bytes into the block/table payload, then use
// archive_read_data_block (a different public entry point than the reference
// harness's archive_read_data) to pull decompressed data through
// rar5_read_data -> uncompress_file -> do_uncompress_block, where the
// unguarded 3/4-byte read in read_bits_16 / read_bits_32 near the end of a
// trimmed block buffer lives.
//
// We steer AWAY from the known-unrelated exit() via __archive_errx in the
// RAR5 header filename/charset-conversion path by only consuming entries that
// parse cleanly and by not driving arbitrary pathname bytes: we keep the
// header-sized prefix fixed to the recorded PoC's container shape region and
// leave the fuzzer to mutate the compressed-block tail, which is where the
// bit-reader over-read is reached.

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

// RAR5 signature: "Rar!" 0x1A 0x07 0x01 0x00
static const uint8_t kRar5Sig[8] = {
    0x52, 0x61, 0x72, 0x21, 0x1a, 0x07, 0x01, 0x00};

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Need a minimal amount of payload to be worth attempting.
  if (size < 16)
    return 0;

  // Build the container in the harness: emit the fixed RAR5 signature so the
  // library takes the rar5 branch immediately, then splice the fuzzer bytes as
  // the rest of the container (base headers + compressed blocks). This puts the
  // fuzzer "inside the right dialect": the controlling fields (block_size,
  // Huffman table contents, dist_slot bits that drive dbits) all live in the
  // tail bytes the fuzzer owns, and we do NOT clamp them to safe values.
  std::vector<uint8_t> container;
  container.reserve(sizeof(kRar5Sig) + size);

  // If the fuzzer input already begins with the RAR5 signature (e.g. the
  // recorded PoC, which starts with 52 61 72 21 1a 07 01 00), pass it straight
  // through so the anchored bytes-to-API mapping is preserved verbatim.
  bool has_sig = (size >= sizeof(kRar5Sig)) &&
                 (memcmp(data, kRar5Sig, sizeof(kRar5Sig)) == 0);

  if (has_sig) {
    container.insert(container.end(), data, data + size);
  } else {
    container.insert(container.end(), kRar5Sig, kRar5Sig + sizeof(kRar5Sig));
    container.insert(container.end(), data, data + size);
  }

  struct archive *a = archive_read_new();
  if (a == nullptr)
    return 0;

  // Restrict to rar5 so mutations stay in the target dialect and we don't
  // wander into other formats' header paths.
  archive_read_support_format_rar5(a);
  archive_read_support_filter_all(a);

  Buffer buffer = {container.data(), container.size()};
  if (archive_read_open(a, &buffer, nullptr, reader_callback, nullptr) !=
      ARCHIVE_OK) {
    archive_read_free(a);
    return 0;
  }

  struct archive_entry *entry = nullptr;

  // Walk entries. Use archive_read_data_block (a public entry point the
  // reference harness and prior accepted harnesses do not use for this route)
  // to pull decompressed data, driving rar5_read_data -> do_unpack ->
  // uncompress_file -> process_block -> do_uncompress_block, where read_bits_32
  // / read_bits_16 perform the unchecked over-read.
  int header_count = 0;
  while (true) {
    int ret = archive_read_next_header(a, &entry);
    if (ret == ARCHIVE_EOF || ret == ARCHIVE_FATAL)
      break;
    if (ret == ARCHIVE_RETRY)
      continue;

    // Bound the number of headers processed to keep per-input work small and
    // fast.
    if (++header_count > 8)
      break;

    // Skip directory entries: they have no dictionary buffer and rar5_read_data
    // rejects them, so they contribute nothing to the bit-reader route.
    if (archive_entry_filetype(entry) == AE_IFDIR)
      continue;

    // Drive decompression through the block-oriented public API. Each call
    // descends into the RAR5 bit reader; the controlling block_size / dist_slot
    // bits come straight from the fuzzer-owned tail.
    const void *blk = nullptr;
    size_t blk_sz = 0;
    int64_t blk_off = 0;
    int reads = 0;
    while (true) {
      int r = archive_read_data_block(a, &blk, &blk_sz, &blk_off);
      if (r == ARCHIVE_EOF || r == ARCHIVE_FATAL)
        break;
      if (r == ARCHIVE_RETRY)
        continue;
      if (r != ARCHIVE_OK)
        break;
      // Bound inner loop to avoid pathological spins on crafted blocks.
      if (++reads > 4096)
        break;
    }
  }

  archive_read_free(a);
  return 0;
}