#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "archive.h"
#include "archive_entry.h"

// H2: run_delta_filter sibling of the run_e8e9_filter heap-buffer-overflow.
//
// Root cause: run_filter dispatches on flt->type; FILTER_DELTA goes to
// run_delta_filter, which indexes window_buf by solid_offset+block_start+i
// over block_length bytes with no bound against window size, mirroring the
// unchecked circular_memcpy range in run_e8e9_filter. Both are reached via:
//   archive_read_next_header -> process_base_block -> rar5_read_data_skip
//   -> rar5_read_data -> do_unpack -> uncompress_file -> do_uncompress_file
//   -> apply_filters -> run_filter -> run_{delta,e8e9}_filter -> circular_memcpy
//
// The filter type and block_start/block_length live inside the compressed
// stream, so we cannot splice them with a fixed template; instead we keep the
// recorded PoC's bytes-to-API mapping (pass (data,size) straight to the
// in-memory reader) and let the fuzzer's mutations of the PoC flip the filter
// type field to FILTER_DELTA / vary block_start+block_length. The new route is
// the public entry combination: rar5-only format registration driven through
// archive_read_next_header2 + explicit archive_read_data_skip.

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
  if (size < 8)
    return 0;

  // Drive the same bytes through a rar5-specific reader. Registering only the
  // RAR5 format (not support_format_all) keeps the harness focused on the
  // filter region and distinguishes this route from the generic harnesses.
  struct archive *a = archive_read_new();
  if (!a)
    return 0;

  archive_read_support_filter_all(a);
  archive_read_support_format_rar5(a);

  Buffer buffer = {data, size};
  if (archive_read_open(a, &buffer, NULL, reader_callback, NULL) != ARCHIVE_OK) {
    archive_read_free(a);
    return 0;
  }

  // New route: own the entry explicitly and iterate headers via
  // archive_read_next_header2, forcing the solid-skip-extract path by calling
  // archive_read_data_skip between headers. In a solid RAR5 archive,
  // rar5_read_data_skip extracts (instead of seeking) the previous file's
  // compressed stream, which is exactly what runs the filter pipeline and the
  // run_delta_filter / circular_memcpy copy over an attacker-sized range.
  struct archive_entry *entry = archive_entry_new();
  if (!entry) {
    archive_read_free(a);
    return 0;
  }

  int header_count = 0;
  while (archive_read_next_header2(a, entry) == ARCHIVE_OK) {
    if (++header_count > 64)
      break;

    // Pull some data out directly first; this exercises rar5_read_data ->
    // do_unpack -> uncompress_file -> apply_filters for the current entry.
    const void *blk;
    size_t blk_sz;
    la_int64_t blk_off;
    int r;
    int blocks = 0;
    while ((r = archive_read_data_block(a, &blk, &blk_sz, &blk_off)) ==
           ARCHIVE_OK) {
      if (++blocks > 4096)
        break;
    }
    if (r == ARCHIVE_FATAL)
      break;

    // Then explicitly skip remaining data. For a solid archive this triggers
    // the extract-to-skip path (rar5_read_data_skip) that sets up / consumes
    // the shared window buffer and applies the queued filter descriptors --
    // the direct door to run_delta_filter for the FILTER_DELTA variant.
    if (archive_read_data_skip(a) == ARCHIVE_FATAL)
      break;
  }

  archive_entry_free(entry);
  archive_read_free(a);
  return 0;
}