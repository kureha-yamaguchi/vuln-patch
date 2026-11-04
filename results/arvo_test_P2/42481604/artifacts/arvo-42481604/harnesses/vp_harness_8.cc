#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

#include "archive.h"
#include "archive_entry.h"

// Reader callback feeding the fuzzed bytes to libarchive, mirroring the
// reference harness so the recorded RAR5 PoC remains a valid seed.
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
  struct archive *a = archive_read_new();
  if (a == NULL)
    return 0;

  // Explicitly restrict to the RAR5 reader so the fuzzer concentrates on the
  // touched region rather than probing other format dispatchers.
  archive_read_support_filter_all(a);
  archive_read_support_format_rar5(a);

  Buffer buffer = {data, size};
  if (archive_read_open(a, &buffer, NULL, reader_callback, NULL) != ARCHIVE_OK) {
    archive_read_free(a);
    return 0;
  }

  std::vector<uint8_t> out(4096, 0);

  struct archive_entry *entry = NULL;
  int header_count = 0;

  while (true) {
    int ret = archive_read_next_header(a, &entry);
    if (ret == ARCHIVE_EOF || ret == ARCHIVE_FATAL)
      break;
    if (ret == ARCHIVE_RETRY)
      continue;
    if (entry == NULL)
      break;

    header_count++;

    // Route NOT taken by the reference harness: use the block-level data API
    // (archive_read_data_block) to pull decompressed data, driving rar5_read_data
    // -> do_unpack -> uncompress_file -> process_block -> do_uncompress_block ->
    // decode_number -> read_bits_16 along a different entry path than the plain
    // archive_read_data loop. Between data pulls we also exercise the skip path
    // (archive_read_data_skip -> rar5_read_data_skip -> skip_unprocessed_bytes),
    // which is where the fix under analysis lives.

    int64_t total_consumed = 0;

    while (true) {
      const void *block = NULL;
      size_t block_size = 0;
      int64_t block_off = 0;

      int r = archive_read_data_block(a, &block, &block_size, &block_off);
      if (r == ARCHIVE_EOF)
        break;
      if (r == ARCHIVE_FATAL)
        break;
      if (r == ARCHIVE_RETRY)
        continue;

      // Metamorphic/consistency oracle: a returned data block that claims a
      // positive size must come with a non-NULL buffer, and its logical offset
      // must be monotonically non-decreasing. Any correct reader upholds this;
      // a bug in the decompression path (e.g. stale window pointer surviving a
      // too-small / merged block) can surface here without a sanitizer trap.
      if (block_size > 0 && block == NULL) {
        fprintf(stderr,
                "[oracle:rar5-block-null] positive block_size=%zu with NULL buffer\n",
                block_size);
        std::abort();
      }
      if (block_off < total_consumed) {
        fprintf(stderr,
                "[oracle:rar5-block-offset] non-monotonic offset: got %lld, "
                "previously consumed %lld\n",
                (long long)block_off, (long long)total_consumed);
        std::abort();
      }

      // Touch the returned memory so ASan observes any under/over-read.
      if (block_size > 0 && block != NULL) {
        const uint8_t *p = reinterpret_cast<const uint8_t *>(block);
        volatile uint8_t sink = 0;
        sink ^= p[0];
        sink ^= p[block_size - 1];
        (void)sink;
      }

      total_consumed = block_off + (int64_t)block_size;

      // Occasionally divert into the skip path to exercise
      // skip_unprocessed_bytes (the patched function) while in the middle of
      // decoding, mixing the data and skip routes.
      if ((block_size & 1) != 0) {
        int sr = archive_read_data_skip(a);
        if (sr == ARCHIVE_FATAL)
          break;
      }
    }

    // After the block loop, also exercise the entry-level skip so the next
    // header is reached through skip_unprocessed_bytes again.
    if (archive_read_data_skip(a) == ARCHIVE_FATAL)
      break;

    if (header_count > 64)
      break;
  }

  archive_read_free(a);
  return 0;
}