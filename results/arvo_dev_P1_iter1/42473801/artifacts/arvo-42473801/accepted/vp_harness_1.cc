#include <stddef.h>
#include <stdint.h>
#include <vector>

#include "archive.h"

// Defensive variant-analysis harness for the RAR5 run_e8e9_filter /
// circular_memcpy heap-buffer-overflow.
//
// Root cause: when a RAR5 filter descriptor (block_start / block_length) is
// applied, run_filter() allocates filtered_buf sized to block_length, and
// run_e8e9_filter() copies window_buf[solid_offset + block_start ..
// solid_offset + block_start + block_length] via circular_memcpy without
// validating that the computed source range actually fits inside the
// allocated window buffer (sized in init_unpack). A crafted/solid archive can
// make these offsets reach outside the window, causing an OOB read.
//
// The crash path is driven entirely from the public archive_read API through
// a solid RAR5 stream: rar5_read_data_skip() -> rar5_read_data() ->
// uncompress_file() -> do_uncompress_file() -> apply_filters() ->
// run_filter() -> run_e8e9_filter() -> circular_memcpy().
//
// To reach rar5_read_data_skip in solid mode we need the generic
// archive_read_next_header / archive_read_data loop, but we also want to
// exercise the *skip* path (which is what the recorded PoC triggers via
// process_base_block -> rar5_read_data_skip when leftover bytes_remaining
// exist for a previous entry). So in addition to reading data we explicitly
// call archive_read_data_skip between/around header reads to push execution
// down the solid-skip path that applies filters.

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
  // Keep the reference harness's bytes-to-API mapping exactly: the whole
  // (data, size) blob is fed to the archive reader via the memory callback.
  // This preserves the recorded PoC as a valid seed.

  // First pass: generic read + data-skip interleave. This drives the solid
  // archive filter/skip machinery (rar5_read_data_skip -> rar5_read_data ->
  // uncompress_file -> apply_filters -> run_filter -> run_e8e9_filter).
  {
    struct archive *a = archive_read_new();
    if (a) {
      archive_read_support_filter_all(a);
      archive_read_support_format_all(a);

      Buffer buffer = {data, size};
      if (archive_read_open(a, &buffer, NULL, reader_callback, NULL) ==
          ARCHIVE_OK) {
        std::vector<uint8_t> data_buffer(65536, 0);
        struct archive_entry *entry;
        int hdr_count = 0;
        while (archive_read_next_header(a, &entry) == ARCHIVE_OK &&
               hdr_count++ < 4096) {
          // Explicitly skip the data of this entry. For solid RAR5 archives
          // this forces extraction + filter application (the crash path),
          // rather than a cheap byte jump. This is the sibling-probing
          // divergence from the reference harness.
          int sret = archive_read_data_skip(a);
          if (sret == ARCHIVE_FATAL)
            break;
        }
      }
      archive_read_free(a);
    }
  }

  // Second pass: read the actual data blocks (not skipping), so filters get
  // applied during use_data/do_unpack as well, covering a different route
  // into apply_filters / run_filter than the skip path above.
  {
    struct archive *a = archive_read_new();
    if (a) {
      archive_read_support_filter_all(a);
      archive_read_support_format_all(a);

      Buffer buffer = {data, size};
      if (archive_read_open(a, &buffer, NULL, reader_callback, NULL) ==
          ARCHIVE_OK) {
        std::vector<uint8_t> data_buffer(65536, 0);
        struct archive_entry *entry;
        int hdr_count = 0;
        while (archive_read_next_header(a, &entry) == ARCHIVE_OK &&
               hdr_count++ < 4096) {
          ssize_t r;
          int iter = 0;
          while ((r = archive_read_data(a, data_buffer.data(),
                                        data_buffer.size())) > 0) {
            if (++iter > 100000)
              break;
          }
          if (r == ARCHIVE_FATAL)
            break;
        }
      }
      archive_read_free(a);
    }
  }

  return 0;
}