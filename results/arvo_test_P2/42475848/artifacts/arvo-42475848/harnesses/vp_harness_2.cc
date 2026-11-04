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
  if (size == 0)
    return 0;

  struct archive *a = archive_read_new();
  if (a == NULL)
    return 0;

  /* NEW ROUTE: register the rar5 format via the by-code public entry point
   * (archive_read_support_format_by_code -> archive_read_support_format_rar5),
   * which no accepted harness exercises. Also add filter support so the PoC's
   * raw bytes-to-API mapping is preserved (same (data,size) buffer, no
   * re-encoding). */
  archive_read_support_filter_all(a);
  archive_read_support_format_by_code(a, ARCHIVE_FORMAT_RAR_V5);

  Buffer buffer = {data, size};
  if (archive_read_open(a, &buffer, NULL, reader_callback, NULL) != ARCHIVE_OK) {
    archive_read_free(a);
    return 0;
  }

  struct archive_entry *entry;

  /* Drive several headers. The key sibling path: when we DON'T fully consume a
   * file's data and then ask for the next header, libarchive invokes the
   * rar5_read_data_skip path (the fix site that now also propagates
   * ARCHIVE_EOF). For solid archives this still runs the full unpacker
   * (do_unpack -> uncompress_file -> do_uncompress_file -> push_window_data ->
   * push_data -> push_data_ready -> update_crc -> crc32) even in skip mode,
   * reaching the window_mask-dependent region along a route distinct from
   * the direct read-all path. */
  int header_count = 0;
  while (header_count < 8 &&
         archive_read_next_header(a, &entry) == ARCHIVE_OK) {
    header_count++;

    /* Alternate behaviour per header to vary the route:
     *  - even headers: use archive_read_data_block (a different public
     *    entry point than archive_read_data, feeding do_unpack directly);
     *  - odd headers: read nothing, forcing the skip path on the next
     *    next_header call. */
    if ((header_count & 1) == 0) {
      const void *block;
      size_t blen;
      int64_t boff;
      int r;
      int iters = 0;
      while (iters++ < 4096) {
        r = archive_read_data_block(a, &block, &blen, &boff);
        if (r == ARCHIVE_EOF || r == ARCHIVE_FATAL)
          break;
        if (r < ARCHIVE_OK)
          break;
        if (blen == 0)
          break;
      }
    }
    /* odd headers: intentionally skip, triggering rar5_read_data_skip. */
  }

  archive_read_free(a);
  return 0;
}