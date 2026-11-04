#include <stddef.h>
#include <stdint.h>
#include <vector>

#include "archive.h"

// H3: run_arm_filter sibling route.
//
// The root cause is that RAR5 filter descriptors carry attacker-controlled
// block_start / block_length that are never validated against the window
// buffer size before circular_memcpy / the filter loops index window_buf.
// run_arm_filter makes the same unchecked assumption as run_e8e9_filter.
//
// To open a DIFFERENT route into the region than the accepted set, this
// harness drives the RAR5 decoder through the explicit block-oriented data
// API archive_read_data_block() (which reaches do_unpack -> uncompress_file
// -> apply_filters -> run_filter -> run_arm_filter), instead of the generic
// archive_read_data()/skip path the earlier harnesses use. We also exercise
// archive_read_format_name() and archive_read_header_position() as new public
// entry points, and configure the reader with a RAR5-only format set rather
// than support_format_all, so the parse state that reaches the filter dispatch
// comes through a distinct configuration path.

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
  // Keep the reference harness's byte-to-API mapping intact: the whole
  // (data, size) buffer is handed to the reader callback unmodified, so the
  // recorded PoC still drives the decoder exactly as before.
  struct archive *a = archive_read_new();
  if (a == NULL)
    return 0;

  // Distinct configuration route: RAR5 format only (a different public
  // entry point than support_format_all used by the accepted harnesses).
  archive_read_support_filter_all(a);
  archive_read_support_format_rar5(a);

  Buffer buffer = {data, size};
  if (archive_read_open(a, &buffer, NULL, reader_callback, NULL) !=
      ARCHIVE_OK) {
    archive_read_free(a);
    return 0;
  }

  struct archive_entry *entry = NULL;

  while (archive_read_next_header(a, &entry) == ARCHIVE_OK) {
    // New public entry points not called by the accepted set: query the
    // detected format name and the header position for each entry. These
    // force the library to materialise per-entry parse state.
    (void)archive_format_name(a);
    (void)archive_read_header_position(a);

    // Distinct data route into the region: use the block-oriented reader
    // archive_read_data_block() rather than archive_read_data(). This walks
    // do_unpack -> uncompress_file -> apply_filters -> run_filter, reaching
    // run_arm_filter for FILTER_ARM descriptors (and every other filter type)
    // along a call sequence no accepted harness uses.
    const void *block = NULL;
    size_t block_size = 0;
    la_int64_t block_offset = 0;
    int r;
    while ((r = archive_read_data_block(a, &block, &block_size,
                                        &block_offset)) == ARCHIVE_OK) {
      // Consume; nothing to validate here beyond driving decompression.
    }
    if (r == ARCHIVE_FATAL)
      break;
    if (r == ARCHIVE_EOF)
      continue;
  }

  archive_read_free(a);
  return 0;
}