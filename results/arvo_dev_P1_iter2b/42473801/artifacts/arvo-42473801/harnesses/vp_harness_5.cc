#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>
#include <unistd.h>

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
  // Keep the PoC bytes-to-API mapping identical to the reference harness:
  // the whole (data, size) is the archive image fed through the memory reader.
  if (size == 0)
    return 0;

  struct archive *a = archive_read_new();
  if (!a)
    return 0;

  // Explicitly register rar5 (a sibling to support_format_all) so the route
  // into the rar5 solid-skip/filter code is taken directly. Also keep the
  // generic registrations so the PoC still parses the way it was shaped.
  archive_read_support_filter_all(a);
  archive_read_support_format_rar5(a);
  archive_read_support_format_rar(a);
  archive_read_support_format_all(a);

  Buffer buffer = {data, size};
  if (archive_read_open(a, &buffer, NULL, reader_callback, NULL) != ARCHIVE_OK) {
    archive_read_free(a);
    return 0;
  }

  struct archive_entry *entry = NULL;

  // Drive the header loop. The crash route runs through
  // rar5_read_data_skip -> rar5_read_data -> do_unpack -> uncompress_file
  // -> apply_filters -> run_filter -> run_e8e9_filter -> circular_memcpy.
  // We exercise a NEW data-extraction route: archive_read_data_block()
  // (a public entry point not used by the accepted harnesses) instead of
  // archive_read_data(). Both enter use_data()/do_unpack() and therefore the
  // same filter apply path, but through a distinct public API call order.
  int header_rounds = 0;
  while (archive_read_next_header(a, &entry) == ARCHIVE_OK) {
    if (++header_rounds > 4096)
      break;

    const void *blk = NULL;
    size_t blk_size = 0;
    la_int64_t blk_offset = 0;
    la_int64_t prev_end = 0;
    int have_prev = 0;

    // Pull data via archive_read_data_block in a loop. This exercises the
    // unpack/apply_filters machinery with the alternate data-ready consumer.
    int data_rounds = 0;
    for (;;) {
      int r = archive_read_data_block(a, &blk, &blk_size, &blk_offset);
      if (r == ARCHIVE_OK) {
        // Metamorphic/consistency oracle: a correct unpacker must hand back
        // monotonically non-overlapping, non-regressing offsets for the data
        // blocks of a single entry. A filter that writes with a bogus
        // block_start/block_length (the root cause here: solid_offset +
        // block_start + block_length indexing past the window buffer) tends to
        // surface as out-of-order / negative extents. Report it as a logic
        // oracle so a fix that merely silences the ASAN read is still caught.
        if (blk_offset < 0) {
          fprintf(stderr,
                  "[oracle:rar5-neg-offset] data block offset < 0 (%lld)\n",
                  (long long)blk_offset);
          std::abort();
        }
        if (have_prev && blk_offset < prev_end) {
          // Overlapping / regressing extents across blocks of one entry.
          fprintf(stderr,
                  "[oracle:rar5-block-overlap] block offset %lld < previous "
                  "end %lld\n",
                  (long long)blk_offset, (long long)prev_end);
          std::abort();
        }
        prev_end = blk_offset + (la_int64_t)blk_size;
        have_prev = 1;

        if (++data_rounds > 100000)
          break;
        continue;
      }
      if (r == ARCHIVE_EOF)
        break;
      if (r == ARCHIVE_WARN)
        continue;
      // ARCHIVE_FATAL / ARCHIVE_RETRY / errors: stop pulling data.
      break;
    }
  }

  archive_read_free(a);
  return 0;
}