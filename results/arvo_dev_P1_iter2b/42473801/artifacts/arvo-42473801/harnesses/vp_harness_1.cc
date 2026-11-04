#include <stddef.h>
#include <stdint.h>
#include <vector>

#include "archive.h"

// This harness drives the RAR5 reader's data-extraction path, where the
// original heap-buffer-overflow lives (circular_memcpy, called from
// run_e8e9_filter -> run_filter -> apply_filters -> do_uncompress_file ->
// uncompress_file -> do_unpack -> rar5_read_data).
//
// The reference target only calls archive_read_data() in the main loop and
// stops on the first failure. The crash, however, is reached through the
// SOLID-archive skip path: rar5_read_data_skip() calls rar5_read_data() with
// NULL buffers to extract-and-discard, which runs the filters and hits the
// filtered_buf / window_buf copy that overflows.
//
// To reach that skip path we must ask the library for the NEXT header after a
// file entry WITHOUT fully consuming the current entry's data, so that
// _archive_read_next_header2() -> archive_read_data_skip() ->
// rar5_read_data_skip() -> process_base_block's skip, and the solid-stream
// re-extraction logic, all fire. We therefore interleave read_next_header
// calls with only PARTIAL data reads, which is exactly a route the generic
// reference target (which drains data fully) does not take.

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

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Carve a single mode byte to choose how we drive the extraction, leaving
  // the rest as the raw archive payload (same bytes->API mapping as the
  // reference target: the payload is handed straight to archive_read_open).
  // We keep the whole (data,size) as the archive when there is no spare byte,
  // so the recorded PoC remains a valid seed.
  uint8_t mode = 0;
  const uint8_t *payload = data;
  size_t payload_len = size;
  if (size >= 1) {
    mode = data[0] & 0x03;
    // Use the full buffer as payload regardless, so mutations of the PoC body
    // stay meaningful; the mode byte only steers the drive loop below.
    payload = data;
    payload_len = size;
  }

  struct archive *a = archive_read_new();
  if (a == NULL)
    return 0;

  archive_read_support_filter_all(a);
  archive_read_support_format_all(a);

  Buffer buffer = {payload, payload_len};
  if (archive_read_open(a, &buffer, NULL, reader_callback, NULL) !=
      ARCHIVE_OK) {
    archive_read_free(a);
    return 0;
  }

  std::vector<uint8_t> data_buffer(getpagesize(), 0);
  struct archive_entry *entry;

  int header_count = 0;
  while (archive_read_next_header(a, &entry) == ARCHIVE_OK) {
    if (++header_count > 4096)
      break;

    switch (mode) {
      case 0:
        // Drain fully (reference-style), but keep going to next header, which
        // for solid archives still forces re-extraction skips.
        {
          ssize_t r;
          while ((r = archive_read_data(a, data_buffer.data(),
                                        data_buffer.size())) > 0)
            ;
          if (r == ARCHIVE_FATAL)
            goto done;
        }
        break;

      case 1:
        // Do NOT read the data at all. This leaves bytes_remaining set, so the
        // next archive_read_next_header triggers archive_read_data_skip ->
        // rar5_read_data_skip, driving the solid-skip extraction path directly
        // into the filter machinery.
        break;

      case 2:
        // Partial read: consume one chunk then move on, leaving a remainder
        // for the skip path to extract-and-discard.
        archive_read_data(a, data_buffer.data(), data_buffer.size());
        break;

      case 3:
        // Explicit skip request, exercising the public skip entry point that
        // routes into rar5_read_data_skip for solid archives.
        if (archive_read_data_skip(a) == ARCHIVE_FATAL)
          goto done;
        break;
    }
  }

done:
  archive_read_free(a);
  return 0;
}