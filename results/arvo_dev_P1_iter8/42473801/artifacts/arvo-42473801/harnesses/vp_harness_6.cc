#include <stddef.h>
#include <stdint.h>
#include <vector>

#include "archive.h"
#include "archive_entry.h"

// Reader callback matching the reference harness's bytes->API mapping:
// hand the whole (data,size) buffer to the library in one shot, no re-encoding.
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
  // Keep the PoC-compatible mapping: the raw bytes ARE the archive stream.
  // parse_filter reads block_start / block_length / type as var-sized fields
  // straight out of the compressed block; those live inside the payload the
  // fuzzer owns, so we give the whole range to the library untouched.
  if (size == 0)
    return 0;

  struct archive *a = archive_read_new();
  if (!a)
    return 0;

  // Explicitly restrict to the RAR5 reader so the fuzzer spends its budget
  // inside the touched format rather than guessing a container. This is the
  // sibling-route anchor for the parse_filter / run_*_filter chain.
  archive_read_support_filter_all(a);
  archive_read_support_format_rar5(a);
  // Also allow the generic path so partially-mutated inputs still parse.
  archive_read_support_format_all(a);

  Buffer buffer = {data, size};
  if (archive_read_open(a, &buffer, NULL, reader_callback, NULL) != ARCHIVE_OK) {
    archive_read_free(a);
    return 0;
  }

  // Use the dedicated archive_entry + archive_read_next_header2 route instead
  // of the reference harness's archive_read_next_header. This drives
  // _archive_read_next_header2 -> rar5_read_header -> process_base_block, where
  // a HEAD_SERVICE record steers through process_head_service -> rar5_read_data_skip
  // -> uncompress_file -> apply_filters -> run_filter (parse_filter supplied the
  // untrusted block_start/block_length). HEAD_SERVICE is a distinct record
  // reaching the same filter machinery as the PoC's HEAD_FILE.
  struct archive_entry *entry = archive_entry_new();
  if (!entry) {
    archive_read_free(a);
    return 0;
  }

  int hdr_calls = 0;
  for (;;) {
    int r;
    // archive_read_next_header2: public entry point not used by prior harnesses.
    r = archive_read_next_header2(a, entry);
    if (r == ARCHIVE_EOF || r == ARCHIVE_FATAL)
      break;
    if (r != ARCHIVE_OK && r != ARCHIVE_WARN)
      break;

    // Drive the block/filter chain via archive_read_data_block (a different
    // public data path than archive_read_data), which walks the same
    // do_unpack -> uncompress_file -> apply_filters -> run_filter region.
    for (;;) {
      const void *dblock = NULL;
      size_t dsize = 0;
      la_int64_t doffset = 0;
      int rd = archive_read_data_block(a, &dblock, &dsize, &doffset);
      if (rd == ARCHIVE_EOF || rd == ARCHIVE_FATAL)
        break;
      if (rd != ARCHIVE_OK && rd != ARCHIVE_WARN)
        break;
      if (dsize == 0)
        break;
    }

    // Explicitly exercise the skip path as well: for solid archives this
    // re-enters rar5_read_data_skip -> uncompress_file -> apply_filters,
    // which is exactly where a parse_filter-supplied block_length drives
    // run_filter's malloc(flt->block_length) and the circular_memcpy read.
    int rs = archive_read_data_skip(a);
    if (rs == ARCHIVE_FATAL)
      break;

    if (++hdr_calls > 64)
      break;
  }

  archive_entry_free(entry);
  archive_read_free(a);
  return 0;
}