#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "archive.h"
#include "archive_entry.h"

namespace {
struct Buffer {
  const uint8_t *buf;
  size_t len;
};

ssize_t reader_callback(struct archive *a, void *client_data,
                        const void **block) {
  (void)a;
  Buffer *buffer = reinterpret_cast<Buffer *>(client_data);
  *block = buffer->buf;
  ssize_t len = (ssize_t)buffer->len;
  buffer->len = 0;
  return len;
}
}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size == 0)
    return 0;

  struct archive *a = archive_read_new();
  if (!a)
    return 0;

  /* Restrict format to rar5 so the fuzzer concentrates on the touched region,
   * while still using only public API. Filter support stays generic so the
   * recorded PoC's framing is handled the same way as the reference target. */
  archive_read_support_filter_all(a);
  archive_read_support_format_rar(a);   /* rar4 */
  archive_read_support_format_rar5(a);  /* rar5 - the region under analysis */
  archive_read_support_format_all(a);

  Buffer buffer = {data, size};
  if (archive_read_open(a, &buffer, NULL, reader_callback, NULL) != ARCHIVE_OK) {
    archive_read_free(a);
    return 0;
  }

  struct archive_entry *entry = NULL;

  while (archive_read_next_header(a, &entry) == ARCHIVE_OK) {
    /* NEW ROUTE: instead of archive_read_data() into a fixed buffer, drive the
     * unpacker through archive_read_data_block(), a distinct public entry point
     * that still funnels into rar5_read_data -> do_unpack -> uncompress_file ->
     * do_uncompress_file -> apply_filters -> run_filter -> run_e8e9_filter ->
     * circular_memcpy. This exercises the same root-cause code along a call path
     * the accepted harnesses do not take. */
    const void *block = NULL;
    size_t block_size = 0;
    la_int64_t block_offset = 0;

    int r;
    la_int64_t prev_end = -1;
    for (;;) {
      block = NULL;
      block_size = 0;
      block_offset = 0;
      r = archive_read_data_block(a, &block, &block_size, &block_offset);
      if (r == ARCHIVE_OK) {
        /* Metamorphic / consistency oracle: a correct block reader must never
         * report a non-empty data block with a NULL pointer, and successive
         * blocks for a single entry must not report overlapping/backwards
         * offsets. A fix that merely silences the OOB symptom but leaves the
         * filtered_buf accounting inconsistent would be caught here. */
        if (block_size > 0 && block == NULL) {
          fprintf(stderr,
                  "[oracle:rar5-null-block] non-empty block (%zu) with NULL "
                  "pointer\n",
                  block_size);
          std::abort();
        }
        if (prev_end >= 0 && block_offset < prev_end) {
          fprintf(stderr,
                  "[oracle:rar5-block-offset] block_offset %lld < previous "
                  "end %lld\n",
                  (long long)block_offset, (long long)prev_end);
          std::abort();
        }
        if (block_offset < 0) {
          fprintf(stderr, "[oracle:rar5-neg-offset] negative block_offset %lld\n",
                  (long long)block_offset);
          std::abort();
        }
        prev_end = block_offset + (la_int64_t)block_size;
        continue;
      }
      break;
    }

    if (r == ARCHIVE_FATAL)
      break;
    /* For the next header, _archive_read_next_header2() will call
     * archive_read_data_skip() on any remaining data, driving the solid-archive
     * rar5_read_data_skip() -> rar5_read_data path as well. */
  }

  archive_read_free(a);
  return 0;
}