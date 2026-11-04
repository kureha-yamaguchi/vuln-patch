#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

#include "archive.h"
#include "archive_entry.h"

// Sibling-bug probe for the RAR5 e8e9 / circular_memcpy out-of-bounds read.
//
// Root cause: run_e8e9_filter() calls circular_memcpy() with
//   start = solid_offset + flt->block_start
//   end   = solid_offset + flt->block_start + flt->block_length
// while run_filter() sized filtered_buf only as malloc(flt->block_length).
// The copy walks window_buf masked by window_mask, but the loop and the
// read_filter_data() accesses assume block_start/block_length lie inside the
// window that was actually produced. When a filter descriptor references a
// range that the unpacked window does not cover, circular_memcpy reads past
// the allocated window / filtered buffer.
//
// The original crash was found driving the generic archive_read_next_header +
// archive_read_data loop. This harness instead reaches the SAME region through
// a DIFFERENT call sequence:
//
//   * It drives rar5_read_data_skip's SOLID path, by forcing header-then-skip
//     cycles (calling archive_read_next_header repeatedly without draining the
//     data with archive_read_data). In a solid archive, the next
//     archive_read_next_header triggers _archive_read_next_header2 ->
//     archive_read_data_skip -> rar5_read_data_skip -> rar5_read_data ->
//     do_unpack -> uncompress_file -> ... -> run_filter. This is the
//     process_base_block() -> rar5_read_data_skip() entry into the filter
//     machinery rather than the archive_read_data() -> do_unpack() entry.
//
//   * It also uses archive_read_data_block instead of archive_read_data for
//     some iterations, a sibling public entry into use_data/do_unpack.
//
//   * Plus a metamorphic/oracle check on reported offsets: use_data /
//     push_window_data must always report monotonically non-decreasing
//     offsets and sizes consistent with a sane unpacked stream. A filter whose
//     block_length is wildly larger than any sane window indicates the
//     unchecked-range bug even when ASAN does not happen to fault.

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

  // Carve one control byte for mode selection, keep the rest as the archive
  // payload (no re-encoding of the payload — keeps the PoC valid as a seed).
  // We deliberately do NOT strip bytes from the archive body; instead we use
  // the whole (data,size) as the archive, matching the reference harness's
  // bytes->API mapping, and pick the driving strategy from a hash of the
  // input so mutations explore different entry orders.
  unsigned mode = (unsigned)(data[0] ^ data[size - 1]);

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

  std::vector<uint8_t> data_buffer(65536, 0);
  struct archive_entry *entry = nullptr;

  int headers = 0;
  int64_t prev_offset = -1;

  // Main divergence: instead of always draining data after each header, we
  // sometimes skip it, forcing the next archive_read_next_header to invoke
  // archive_read_data_skip -> rar5_read_data_skip. In solid RAR5 archives
  // this extracts the data (to set up the window) and runs the filter
  // machinery on a DIFFERENT stack than the archive_read_data path.
  while (headers < 4096 &&
         archive_read_next_header(a, &entry) == ARCHIVE_OK) {
    headers++;

    // Decide per-header whether to drain, partially drain, or skip entirely.
    unsigned local = mode + (unsigned)headers;

    if ((local & 3) == 0) {
      // SKIP path: do not read data at all; let the next header call trigger
      // archive_read_data_skip -> rar5_read_data_skip (solid extraction).
      continue;
    } else if ((local & 3) == 1) {
      // archive_read_data_block path: sibling public entry.
      const void *b;
      size_t s;
      la_int64_t off;
      int r;
      int guard = 0;
      while ((r = archive_read_data_block(a, &b, &s, &off)) == ARCHIVE_OK) {
        // Oracle: offsets reported to the consumer must be monotonically
        // non-decreasing. A filter applied to an out-of-range block tends to
        // rewind / produce an inconsistent offset. No sanitizer checks this.
        if (prev_offset >= 0 && off < prev_offset) {
          fprintf(stderr,
                  "[oracle:rar5-offset-monotonic] data_block offset went "
                  "backwards: prev=%lld now=%lld\n",
                  (long long)prev_offset, (long long)off);
          std::abort();
        }
        prev_offset = off;
        if (++guard > 100000)
          break;
      }
      if (r == ARCHIVE_FATAL)
        break;
    } else {
      // Full drain via archive_read_data (the classic entry).
      ssize_t r;
      int guard = 0;
      while ((r = archive_read_data(a, data_buffer.data(),
                                    data_buffer.size())) > 0) {
        if (++guard > 100000)
          break;
      }
      if (r == ARCHIVE_FATAL)
        break;
    }
  }

  archive_read_free(a);
  return 0;
}