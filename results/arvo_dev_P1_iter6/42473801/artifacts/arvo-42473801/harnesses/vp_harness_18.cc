#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>
#include <unistd.h>

#include "archive.h"
#include "archive_entry.h"

// Reader callback matching the reference harness's byte-to-API mapping:
// hand the whole buffer to libarchive in one shot.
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

// This harness opens a DIFFERENT route into the rar5 filter region than the
// reference harness:
//   - It registers ONLY the rar5 format (archive_read_support_format_rar5),
//     a public entry point the generic harness reaches only via _all.
//   - It drives the parsed state through archive_read_data_block()
//     (a distinct public read entry) in addition to the usual
//     next_header/read_data loop, giving do_unpack -> uncompress_file ->
//     apply_filters -> run_filter a second public call path.
// The intent (H3) is to let the fuzzer mutate the PoC into FILTER_ARM
// descriptors so run_arm_filter / circular_memcpy are reached along a path
// the fix did not harden.
//
// The PoC bytes are passed to the API exactly as the reference harness does:
// the raw (data,size) buffer is the archive content, no prefix consumed.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size == 0)
    return 0;

  struct archive *a = archive_read_new();
  if (a == NULL)
    return 0;

  // Only RAR5 filters/formats: narrower route than support_*_all.
  archive_read_support_filter_all(a);
  archive_read_support_format_rar5(a);

  Buffer buffer = {data, size};
  if (archive_read_open(a, &buffer, NULL, reader_callback, NULL) != ARCHIVE_OK) {
    archive_read_free(a);
    return 0;
  }

  std::vector<uint8_t> data_buffer(getpagesize(), 0);
  struct archive_entry *entry = NULL;

  while (archive_read_next_header(a, &entry) == ARCHIVE_OK) {
    // Route A: block-based public read entry (archive_read_data_block),
    // distinct from archive_read_data used by the reference harness.
    // This drives do_unpack -> uncompress_file -> apply_filters -> run_filter.
    for (;;) {
      const void *blk = NULL;
      size_t blk_size = 0;
      la_int64_t blk_off = 0;
      int r = archive_read_data_block(a, &blk, &blk_size, &blk_off);
      if (r == ARCHIVE_EOF || r == ARCHIVE_FATAL || r == ARCHIVE_WARN)
        break;
      if (r != ARCHIVE_OK)
        break;
      if (blk_size == 0)
        break;
    }
  }

  archive_read_free(a);
  return 0;
}