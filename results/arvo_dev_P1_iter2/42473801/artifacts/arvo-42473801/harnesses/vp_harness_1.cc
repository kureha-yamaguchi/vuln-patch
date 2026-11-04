#include <stddef.h>
#include <stdint.h>
#include <vector>

#include "archive.h"

// Defensive variant-analysis harness for the RAR5 run_e8e9_filter /
// circular_memcpy heap-buffer-overflow. We reach the crash region through the
// public libarchive read API, using the same bytes->API mapping as the
// reference fuzzer so the recorded PoC remains a valid seed.
//
// Root cause: when a RAR5 filter descriptor is applied (apply_filters ->
// run_filter -> run_e8e9_filter -> circular_memcpy), the filter's
// block_start / block_length (combined with solid_offset and the window
// buffer size allocated in init_unpack) are not validated against the actual
// window buffer bounds, so circular_memcpy reads out of bounds.
//
// The crash path goes through rar5_read_data_skip (solid-archive data skipping
// extracts data into the window). To exercise siblings of the same root cause
// we must drive the archive deep enough that the unpacker runs filters. Two
// ways to trigger that:
//   (A) iterate next_header which, for solid archives, triggers
//       rar5_read_data_skip -> uncompress_file -> apply_filters (the exact
//       crash path in the report), and
//   (B) call archive_read_data explicitly on each entry, which reaches
//       do_unpack -> uncompress_file -> apply_filters along a different route.
// We do both to open two routes into the same region.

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
  // Use one low-entropy byte from the tail (if present) to pick which
  // explore-mode we run, so the fuzzer can toggle between routes while the
  // seed PoC still maps to a valid mode. We do NOT consume bytes from the
  // front: the whole (data,size) buffer must stay intact as the archive image
  // so the PoC remains valid.
  unsigned mode = 0;
  if (size > 0)
    mode = data[size - 1] & 0x3u;

  struct archive *a = archive_read_new();
  if (!a)
    return 0;

  archive_read_support_filter_all(a);
  archive_read_support_format_all(a);

  Buffer buffer = {data, size};
  if (archive_read_open(a, &buffer, NULL, reader_callback, NULL) !=
      ARCHIVE_OK) {
    archive_read_free(a);
    return 0;
  }

  std::vector<uint8_t> data_buffer(4096, 0);
  struct archive_entry *entry = NULL;

  // Route selection:
  //   mode 0,2: read data for each entry (do_unpack path), letting the next
  //             header read also trigger the skip path for the prior entry.
  //   mode 1:   do NOT read data, so each next_header call triggers
  //             rar5_read_data_skip on the previous entry (the exact crash
  //             path in the report) for solid archives.
  //   mode 3:   explicitly call archive_read_data_skip between headers.
  int header_ret;
  int guard = 0;
  while ((header_ret = archive_read_next_header(a, &entry)) == ARCHIVE_OK) {
    if (++guard > 4096)
      break;

    if (mode == 0 || mode == 2) {
      ssize_t r;
      while ((r = archive_read_data(a, data_buffer.data(),
                                    data_buffer.size())) > 0)
        ;
      if (r == ARCHIVE_FATAL)
        break;
    } else if (mode == 3) {
      if (archive_read_data_skip(a) == ARCHIVE_FATAL)
        break;
    }
    // mode 1: deliberately leave unconsumed data so the subsequent
    // next_header triggers the data-skip extraction path.
  }

  archive_read_free(a);
  return 0;
}