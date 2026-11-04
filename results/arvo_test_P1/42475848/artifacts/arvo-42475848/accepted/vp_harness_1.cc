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

// Pass 1: the anchor. Same mapping and driving as the reference harness:
// all filters + all formats, archive_read_data with a page-sized buffer.
static void pass_read_data(const uint8_t *buf, size_t len) {
  struct archive *a = archive_read_new();
  if (!a) return;
  archive_read_support_filter_all(a);
  archive_read_support_format_all(a);

  Buffer buffer = {buf, len};
  if (archive_read_open(a, &buffer, NULL, reader_callback, NULL) !=
      ARCHIVE_OK) {
    archive_read_free(a);
    return;
  }

  std::vector<uint8_t> data_buffer(getpagesize(), 0);
  struct archive_entry *entry;
  la_ssize_t r;
  while (archive_read_next_header(a, &entry) == ARCHIVE_OK) {
    while ((r = archive_read_data(a, data_buffer.data(),
                                  data_buffer.size())) > 0)
      ;
    if (r == ARCHIVE_FATAL)
      break;
  }

  archive_read_free(a);
}

// Pass 2: divergence. Drive the *same* parsed state deeper into the
// rar5 unpacker along a different route than the generic reference harness.
// Here we deliberately interleave archive_read_data_block (the block-level
// consumer that archive_read_data calls internally) with explicit
// archive_read_data_skip calls. Skipping drives rar5_read_data_skip ->
// do_unpack -> uncompress_file -> do_uncompress_file -> push_window_data ->
// push_data -> push_data_ready -> update_crc -> crc32, which is a route
// into the crash region (via the skip/solid-stream side effect) that the
// straight archive_read_data loop in pass 1 does not exercise the same way.
static void pass_block_and_skip(const uint8_t *buf, size_t len) {
  struct archive *a = archive_read_new();
  if (!a) return;
  archive_read_support_filter_all(a);
  archive_read_support_format_all(a);

  Buffer buffer = {buf, len};
  if (archive_read_open(a, &buffer, NULL, reader_callback, NULL) !=
      ARCHIVE_OK) {
    archive_read_free(a);
    return;
  }

  struct archive_entry *entry;
  int header_count = 0;
  while (archive_read_next_header(a, &entry) == ARCHIVE_OK) {
    // Use the choice byte from the first header byte of the archive to vary
    // between block-level reads, posix reads, and skips, so mutations can
    // explore different orderings of entering the unpacker.
    unsigned sel = (len > 0) ? buf[(header_count) % len] : 0;

    if ((sel & 1u) == 0) {
      // Block-level read loop: this is the internal consumer path that
      // archive_read_data delegates to. Driving it directly exercises
      // rar5_read_data via archive_read_data_block.
      const void *block = NULL;
      size_t bsize = 0;
      la_int64_t boff = 0;
      int rr;
      int guard = 0;
      while ((rr = archive_read_data_block(a, &block, &bsize, &boff)) ==
             ARCHIVE_OK) {
        if (bsize == 0) {
          if (++guard > 100000) break;
        }
        if (++guard > 1000000) break;
      }
      if (rr == ARCHIVE_FATAL)
        break;
    } else {
      // Skip path: drives rar5_read_data_skip -> do_unpack, which for solid
      // streams still fully processes the block (building the window and
      // running update_crc) while in skip mode.
      if (archive_read_data_skip(a) == ARCHIVE_FATAL)
        break;
    }

    if (++header_count > 4096)
      break;
  }

  archive_read_free(a);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Anchor: exact PoC mapping (data,size) -> archive_read_open reader.
  pass_read_data(data, size);

  // Explore: same bytes, different route into the touched region.
  pass_block_and_skip(data, size);

  return 0;
}