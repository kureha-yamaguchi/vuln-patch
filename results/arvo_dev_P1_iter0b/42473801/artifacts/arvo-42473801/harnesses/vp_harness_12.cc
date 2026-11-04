#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

#include "archive.h"
#include "archive_entry.h"

// Defensive variant-analysis harness for the rar5 circular_memcpy /
// run_e8e9_filter heap-buffer-overflow family.
//
// Root cause: run_filter() allocates rar->cstate.filtered_buf with
// malloc(flt->block_length), but run_e8e9_filter() (via circular_memcpy and
// write_filter_data) copies / writes using
//   solid_offset + block_start .. solid_offset + block_start + block_length
// into the window / filtered buffer, trusting filter offsets and the window
// mask. When filter block_start/block_length (attacker controlled) exceed what
// the allocated buffer / window can hold, the memcpy and the subsequent
// read_filter_data/write_filter_data run out of bounds.
//
// The already-covered crash walks the standard
//   archive_read_next_header -> (solid skip) -> rar5_read_data_skip
//     -> uncompress_file -> apply_filters -> run_filter -> run_e8e9_filter
// path, with the innermost fault at the circular_memcpy __asan_memcpy.
//
// This harness drives the SAME input shape but through a DIFFERENT call
// sequence into the region:
//   * It explicitly calls archive_read_data() (and data_block) on every
//     entry, so the filter machinery is reached via do_unpack() ->
//     uncompress_file() rather than only via the solid-skip path inside
//     _archive_read_next_header2's implicit data_skip. This exercises the
//     rar5_read_data entry (non-skip_mode) branch where the
//     "written too many bytes" guard and use_data() paths differ.
//   * It then adds a metamorphic / state oracle (no sanitizer performs it):
//     for each successfully returned data block, the reported offset+size must
//     stay within the entry's declared size when that size is known, and the
//     cumulative amount of data handed out by archive_read_data must be
//     monotone non-decreasing in offset. A filter that over-copies into
//     filtered_buf and pushes it to the user as "ready data" can surface here
//     as an offset/size relation violation even on builds where the raw OOB
//     was masked.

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
  // Same bytes-to-API mapping as the reference harness: the whole input is the
  // archive image, handed to archive_read via a single-shot reader callback.
  struct archive *a = archive_read_new();
  if (!a)
    return 0;

  archive_read_support_filter_all(a);
  archive_read_support_format_all(a);

  Buffer buffer = {data, size};
  if (archive_read_open(a, &buffer, nullptr, reader_callback, nullptr) !=
      ARCHIVE_OK) {
    archive_read_free(a);
    return 0;
  }

  struct archive_entry *entry = nullptr;
  int header_calls = 0;

  while (archive_read_next_header(a, &entry) == ARCHIVE_OK) {
    if (++header_calls > 4096)
      break;

    // Declared uncompressed size of this entry, if the format set it.
    int have_size = archive_entry_size_is_set(entry);
    int64_t declared_size = have_size ? archive_entry_size(entry) : -1;

    // Drive data extraction through archive_read_data_block, which routes to
    // rar5_read_data in NON-skip mode (unlike the solid data-skip path that
    // the already-covered crash walks). This exercises do_unpack ->
    // uncompress_file -> apply_filters -> run_filter -> run_e8e9_filter with a
    // different caller state.
    int64_t prev_end = -1;
    int block_iters = 0;
    for (;;) {
      const void *blk = nullptr;
      size_t blk_size = 0;
      int64_t blk_off = 0;

      int r = archive_read_data_block(a, &blk, &blk_size, &blk_off);
      if (r == ARCHIVE_EOF)
        break;
      if (r == ARCHIVE_FATAL || r == ARCHIVE_WARN) {
        // WARN/FATAL: stop pulling data from this entry.
        if (r == ARCHIVE_FATAL)
          break;
      }
      if (r != ARCHIVE_OK && r != ARCHIVE_WARN)
        break;

      if (++block_iters > 100000)
        break;

      // [oracle:rar5_filter_block_bounds]
      // Any correct unpacker hands back blocks whose [offset, offset+size)
      // falls inside the declared uncompressed size. The rar5 filter code
      // builds filtered_buf / push_data_ready ranges from attacker-controlled
      // block_start+block_length; if those escape the buffer the over-copied
      // data is still delivered here with an offset/size that contradicts the
      // entry's own declared size. That inconsistency is invisible to ASan
      // when the OOB bytes happen to land in a valid redzone-free page, but it
      // is still a correctness bug of the same root cause.
      if (have_size && declared_size >= 0 && blk != nullptr) {
        if (blk_off < 0) {
          fprintf(stderr,
                  "[oracle:rar5_filter_block_bounds] negative block offset "
                  "%lld\n",
                  (long long)blk_off);
          std::abort();
        }
        // Guard against overflow of blk_off + blk_size.
        if ((uint64_t)blk_off + (uint64_t)blk_size <
            (uint64_t)blk_off) {
          fprintf(stderr,
                  "[oracle:rar5_filter_block_bounds] offset+size overflow "
                  "off=%lld size=%zu\n",
                  (long long)blk_off, blk_size);
          std::abort();
        }
        int64_t end = blk_off + (int64_t)blk_size;
        if (end > declared_size) {
          fprintf(stderr,
                  "[oracle:rar5_filter_block_bounds] block end %lld exceeds "
                  "declared size %lld (off=%lld size=%zu)\n",
                  (long long)end, (long long)declared_size,
                  (long long)blk_off, blk_size);
          std::abort();
        }
      }

      // [oracle:rar5_block_offset_monotone]
      // A correct stream delivers blocks with non-decreasing offsets whose
      // ranges do not overlap previously returned data. The filter path in
      // run_filter advances last_write_ptr by block_length after pushing
      // filtered_buf; a mis-sized filter block can make the pushed range
      // overlap or precede prior data. Report that explicitly.
      if (blk != nullptr && blk_size > 0) {
        if (prev_end >= 0 && blk_off < prev_end) {
          fprintf(stderr,
                  "[oracle:rar5_block_offset_monotone] block offset %lld "
                  "precedes previous end %lld\n",
                  (long long)blk_off, (long long)prev_end);
          std::abort();
        }
        prev_end = blk_off + (int64_t)blk_size;
      }
    }
  }

  archive_read_free(a);
  return 0;
}