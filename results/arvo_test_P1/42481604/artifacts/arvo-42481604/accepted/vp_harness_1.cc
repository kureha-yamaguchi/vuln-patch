#include <stddef.h>
#include <stdint.h>
#include <vector>
#include "archive.h"

#include <unistd.h>
#include <string.h>

struct Buffer {
  const uint8_t *buf;
  size_t len;
};

static ssize_t reader_callback(struct archive *a, void *client_data,
                               const void **block) {
  (void)a;
  Buffer *buffer = reinterpret_cast<Buffer *>(client_data);
  *block = buffer->buf;
  ssize_t len = buffer->len;
  buffer->len = 0;
  return len;
}

// Pass 1: the reference mapping, but restricted to the RAR5 reader so every
// mutation of the seed lands in the rar5 decompressor
// (archive_read_data -> rar5_read_data -> ... -> process_block ->
// do_uncompress_block -> decode_number -> read_bits_16).
static void pass_read_data(const uint8_t *buf, size_t len, size_t chunk) {
  struct archive *a = archive_read_new();
  if (!a) return;
  archive_read_support_filter_all(a);
  archive_read_support_format_rar5(a);

  Buffer buffer = {buf, len};
  if (archive_read_open(a, &buffer, NULL, reader_callback, NULL) !=
      ARCHIVE_OK) {
    archive_read_free(a);
    return;
  }

  std::vector<uint8_t> data_buffer(chunk, 0);
  struct archive_entry *entry;
  int guard = 0;
  while (guard++ < 4096) {
    int ret = archive_read_next_header(a, &entry);
    if (ret == ARCHIVE_EOF || ret == ARCHIVE_FATAL)
      break;
    if (ret == ARCHIVE_RETRY)
      continue;
    ssize_t r;
    while ((r = archive_read_data(a, data_buffer.data(),
                                  data_buffer.size())) > 0)
      ;
    if (r == ARCHIVE_FATAL)
      break;
  }
  archive_read_free(a);
}

// Pass 2: same bytes, but drive the decompressor through
// archive_read_data_block directly, and alternate with
// archive_read_data_skip (rar5_read_data_skip -> rar5_read_data in solid
// archives), so block state is left half-consumed between entries.
static void pass_read_block(const uint8_t *buf, size_t len) {
  struct archive *a = archive_read_new();
  if (!a) return;
  archive_read_support_filter_all(a);
  archive_read_support_format_rar5(a);

  Buffer buffer = {buf, len};
  if (archive_read_open(a, &buffer, NULL, reader_callback, NULL) !=
      ARCHIVE_OK) {
    archive_read_free(a);
    return;
  }

  struct archive_entry *entry;
  int idx = 0;
  int guard = 0;
  while (guard++ < 4096) {
    int ret = archive_read_next_header(a, &entry);
    if (ret == ARCHIVE_EOF || ret == ARCHIVE_FATAL)
      break;
    if (ret == ARCHIVE_RETRY)
      continue;
    if (idx++ & 1) {
      // Read one block first, then skip the remainder.
      const void *blk = NULL;
      size_t sz = 0;
      la_int64_t off = 0;
      int r = archive_read_data_block(a, &blk, &sz, &off);
      if (r == ARCHIVE_FATAL)
        break;
      if (archive_read_data_skip(a) == ARCHIVE_FATAL)
        break;
      continue;
    }
    int r;
    int inner = 0;
    do {
      const void *blk = NULL;
      size_t sz = 0;
      la_int64_t off = 0;
      r = archive_read_data_block(a, &blk, &sz, &off);
      if (r == ARCHIVE_OK && blk && sz) {
        // Touch the produced data so bogus output pointers get noticed.
        volatile uint8_t sink = ((const uint8_t *)blk)[0];
        sink ^= ((const uint8_t *)blk)[sz - 1];
        (void)sink;
      }
    } while (r == ARCHIVE_OK && inner++ < 100000);
    if (r == ARCHIVE_FATAL)
      break;
  }
  archive_read_free(a);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *buf, size_t len) {
  if (len == 0)
    return 0;

  // Main, anchored route: identical bytes-to-API mapping as the reference.
  pass_read_data(buf, len, (size_t)getpagesize());

  // Different user buffer size: changes how archive_read_data slices output
  // and therefore how often rar5_read_data re-enters do_uncompress_file.
  static const size_t sizes[] = {1, 7, 64, 513, 65536};
  pass_read_data(buf, len, sizes[len % (sizeof(sizes) / sizeof(sizes[0]))]);

  // Block-level and skip-based route into the same decompressor.
  pass_read_block(buf, len);

  return 0;
}