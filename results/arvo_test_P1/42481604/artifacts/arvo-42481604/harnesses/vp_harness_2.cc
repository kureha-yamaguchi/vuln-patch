#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

#include "archive.h"
#include "archive_entry.h"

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

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size < 8)
    return 0;

  // Carve a 1-byte mode selector from the input, then treat the WHOLE
  // (data, size) as the archive payload exactly like the reference harness
  // (same bytes-to-API mapping; the PoC remains a valid seed because the
  // archive bytes are passed verbatim through the reader callback).
  const uint8_t mode = data[0];

  struct archive *a = archive_read_new();
  if (a == nullptr)
    return 0;

  // Restrict to RAR5 specifically to keep the fuzzer focused on the
  // touched region, but keep the generic open path intact.
  archive_read_support_filter_all(a);
  archive_read_support_format_rar5(a);
  archive_read_support_format_all(a);

  Buffer buffer = {data, size};
  if (archive_read_open(a, &buffer, nullptr, reader_callback, nullptr)
      != ARCHIVE_OK) {
    archive_read_free(a);
    return 0;
  }

  struct archive_entry *entry = nullptr;

  while (1) {
    int ret = archive_read_next_header(a, &entry);
    if (ret == ARCHIVE_EOF || ret == ARCHIVE_FATAL)
      break;
    if (ret == ARCHIVE_RETRY)
      continue;

    // NEW ROUTE: instead of only draining each entry with archive_read_data
    // in page-sized chunks (what the accepted harnesses do), drive the same
    // parsed RAR5 decompression state through archive_read_data_block()
    // directly for some entries. This reaches rar5_read_data -> do_unpack ->
    // uncompress_file -> process_block -> do_uncompress_block ->
    // decode_number -> read_bits_16 along a different public entry path.
    const uint8_t per_entry = (uint8_t)(mode ^ (uint8_t)size);

    if (per_entry & 1) {
      // Block-oriented consumption: archive_read_data_block feeds the same
      // RAR5 unpacker but via archive_virtual.c:archive_read_data_block,
      // a public entry point the generic loop does not call.
      while (1) {
        const void *block = nullptr;
        size_t block_len = 0;
        int64_t offset = 0;
        int r = archive_read_data_block(a, &block, &block_len, &offset);
        if (r == ARCHIVE_EOF)
          break;
        if (r == ARCHIVE_FATAL)
          break;
        if (r == ARCHIVE_RETRY)
          continue;
        // Touch the returned data so sanitizers observe any overflow in the
        // block the unpacker handed back.
        if (block != nullptr && block_len > 0) {
          const uint8_t *bp = reinterpret_cast<const uint8_t *>(block);
          volatile uint8_t sink = 0;
          sink ^= bp[0];
          sink ^= bp[block_len - 1];
          (void)sink;
        }
      }
    } else if (per_entry & 2) {
      // Interleave tiny reads (varying request sizes) with a skip. Small,
      // odd request sizes drive archive_read_data's partial-copy logic and
      // repeatedly re-enter the decompressor, stressing the same bit-reader
      // bounds assumption from a different cadence than page-sized reads.
      std::vector<uint8_t> tmp(1 + ((size_t)data[1] % 37), 0);
      la_ssize_t r;
      int iters = 0;
      while ((r = archive_read_data(a, tmp.data(), tmp.size())) > 0) {
        if (++iters > 100000)
          break;
      }
      if (r == ARCHIVE_FATAL)
        break;
      // Then explicitly request a skip of the (possibly still-pending)
      // remainder, exercising rar5_read_data_skip through the skip path.
      archive_read_data_skip(a);
    } else {
      // Baseline drain (keeps the anchored crash reachable for the seed),
      // but with a non-page-sized buffer so the re-entry pattern differs.
      std::vector<uint8_t> drain(4096 + ((size_t)data[2] % 97), 0);
      la_ssize_t r;
      int iters = 0;
      while ((r = archive_read_data(a, drain.data(), drain.size())) > 0) {
        if (++iters > 100000)
          break;
      }
      if (r == ARCHIVE_FATAL)
        break;
    }
  }

  archive_read_free(a);
  return 0;
}