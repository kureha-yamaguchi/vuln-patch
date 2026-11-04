#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <unistd.h>

#include "archive.h"
#include "archive_entry.h"

// Reference-harness reader callback: hand the whole buffer to the library once.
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
  // Keep the reference harness's byte-to-API mapping EXACTLY: the entire
  // (data,size) buffer is fed to archive_read_open through the reader
  // callback, with no prefix consumed and no re-encoding. This keeps the
  // recorded RAR5 PoC a valid seed that drives the same parse into
  // process_base_block -> rar5_read_data_skip -> uncompress_file ->
  // apply_filters -> run_filter -> circular_memcpy.

  struct archive *a = archive_read_new();
  if (!a)
    return 0;

  archive_read_support_filter_all(a);
  archive_read_support_format_all(a);

  Buffer buffer = {data, size};
  if (archive_read_open(a, &buffer, NULL, reader_callback, NULL) != ARCHIVE_OK) {
    archive_read_free(a);
    return 0;
  }

  // Explore via a DIFFERENT entry route than the reference/accepted harnesses:
  // instead of the plain archive_read_data() byte-buffer loop, iterate headers
  // and alternately drive each entry's payload through archive_read_data_block()
  // (public entry -> rar5_read_data) and archive_read_data_skip() (public entry
  // -> rar5_read_data_skip). In a solid RAR5 archive these skip/extract calls
  // force do_uncompress_file -> apply_filters -> run_filter with the untrusted
  // filter block_start/block_length descriptors, exercising the run_filter
  // malloc(flt->block_length) and the circular_memcpy overread along a call
  // ordering the existing harnesses do not use.

  struct archive_entry *entry = NULL;
  int header_count = 0;

  while (archive_read_next_header(a, &entry) == ARCHIVE_OK) {
    if (++header_count > 4096)
      break;

    // Alternate the exercised data path per header so the fuzzer explores
    // both the block-wise read entry and the skip (extract-and-dispose for
    // solid archives) entry, both of which route into the filter runners.
    if ((header_count & 1) == 0) {
      // Route A: archive_read_data_block -> rar5_read_data -> do_unpack ->
      // uncompress_file -> apply_filters -> run_filter.
      const void *blk = NULL;
      size_t blk_sz = 0;
      la_int64_t blk_off = 0;
      int r;
      int guard = 0;
      while ((r = archive_read_data_block(a, &blk, &blk_sz, &blk_off)) ==
             ARCHIVE_OK) {
        if (++guard > 65536)
          break;
      }
      if (r == ARCHIVE_FATAL)
        break;
    } else {
      // Route B: archive_read_data_skip -> rar5_read_data_skip. In a solid
      // archive this extracts-and-disposes, driving the exact
      // uncompress_file -> apply_filters -> run_filter chain from the PoC
      // but reached through the explicit public skip entry point rather than
      // the implicit skip in the next-header path.
      int r = archive_read_data_skip(a);
      if (r == ARCHIVE_FATAL)
        break;
    }
  }

  archive_read_free(a);
  return 0;
}