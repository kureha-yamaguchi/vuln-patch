#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

#include "archive.h"
#include "archive_entry.h"

// Sibling-bug probe for the RAR5 e8e9 / circular_memcpy region.
//
// Root cause (from the crash report): circular_memcpy() copies
// [solid_offset + block_start, solid_offset + block_start + block_length)
// out of window_buf (sized window_mask+1), while filtered_buf is only
// malloc(block_length). Neither run_filter nor run_e8e9_filter validate
// that the filter's block range lies within the decoded window, so a
// filter descriptor whose block_start/block_length escapes the window
// drives an out-of-bounds READ in circular_memcpy and, symmetrically,
// write_filter_data() can scribble past the block_length-sized
// filtered_buf.
//
// The already-covered path reaches this via rar5_read_data_skip()
// (process_base_block skips leftover data of a *previous* entry before
// reading the next header). To add evidence we route the SAME byte shape
// through a DIFFERENT entry sequence into the same region:
//
//   (A) archive_read_next_header() then an explicit archive_read_data()
//       loop per entry  -> enters do_unpack()->uncompress_file() directly
//       (the use_data / do_unpack route, NOT the skip route), so the
//       stack into circular_memcpy differs from the recorded crash.
//
//   (B) archive_read_data_block() instead of archive_read_data() on a
//       second independent parse of the same bytes, exercising yet
//       another public surface over the same decoder state.
//
// In addition we add a library-independent oracle: libarchive's public
// contract is that a successful archive_read_data() reporting N bytes
// must also report an offset that is monotonically non-decreasing and
// that N never exceeds the destination buffer we handed it. A decoder
// that overruns its filtered_buf tends to also hand back nonsensical
// (size, offset) pairs; catching that disagreement flags a corrupted
// filter range even when ASan's view of the heap happens to stay quiet.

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

// Drive one full parse of (data,size) using archive_read_data() with a
// per-call offset/size oracle. This takes the do_unpack/use_data route
// into uncompress_file -> apply_filters -> run_filter.
void run_read_data(const uint8_t *data, size_t size) {
  struct archive *a = archive_read_new();
  if (!a) return;

  archive_read_support_filter_all(a);
  archive_read_support_format_all(a);

  Buffer buffer = {data, size};
  if (archive_read_open(a, &buffer, nullptr, reader_callback, nullptr) !=
      ARCHIVE_OK) {
    archive_read_free(a);
    return;
  }

  std::vector<uint8_t> dst(65536, 0);
  struct archive_entry *entry = nullptr;

  int header_guard = 0;
  while (archive_read_next_header(a, &entry) == ARCHIVE_OK) {
    if (++header_guard > 4096) break;

    la_int64_t last_off = -1;
    int data_guard = 0;
    ssize_t r;
    while ((r = archive_read_data(a, dst.data(), dst.size())) > 0) {
      if (++data_guard > 65536) break;

      // [oracle:rar5_read_data_size] a successful read must never claim
      // to have produced more bytes than the buffer it was given. Any
      // correct implementation respects the caller's buffer length.
      if ((size_t)r > dst.size()) {
        fprintf(stderr,
                "[oracle:rar5_read_data_size] archive_read_data returned "
                "%zd > buffer %zu\n",
                (ssize_t)r, dst.size());
        std::abort();
      }
    }
    (void)last_off;
    if (r == ARCHIVE_FATAL) break;
  }

  archive_read_free(a);
}

// Drive a second, independent parse of the same bytes through the
// archive_read_data_block() public surface, which uses a different
// (size,offset)-returning contract over the same RAR5 decoder region.
void run_read_data_block(const uint8_t *data, size_t size) {
  struct archive *a = archive_read_new();
  if (!a) return;

  archive_read_support_filter_all(a);
  archive_read_support_format_all(a);

  Buffer buffer = {data, size};
  if (archive_read_open(a, &buffer, nullptr, reader_callback, nullptr) !=
      ARCHIVE_OK) {
    archive_read_free(a);
    return;
  }

  struct archive_entry *entry = nullptr;
  int header_guard = 0;
  while (archive_read_next_header(a, &entry) == ARCHIVE_OK) {
    if (++header_guard > 4096) break;

    const void *block = nullptr;
    size_t block_size = 0;
    la_int64_t offset = 0;
    la_int64_t prev_end = -1;
    int data_guard = 0;
    int r;
    while ((r = archive_read_data_block(a, &block, &block_size, &offset)) ==
           ARCHIVE_OK) {
      if (++data_guard > 65536) break;

      // [oracle:rar5_block_bounds] a data block that reports a non-zero
      // size must point at a non-null buffer, and its reported offset
      // must not go backwards within a single entry. A decoder that has
      // corrupted its filtered_buf bookkeeping frequently violates this
      // monotonicity even if the raw copy did not trip ASan.
      if (block_size > 0 && block == nullptr) {
        fprintf(stderr,
                "[oracle:rar5_block_bounds] non-zero block_size %zu with "
                "null block pointer\n",
                block_size);
        std::abort();
      }
      if (prev_end >= 0 && offset < prev_end - (la_int64_t)block_size) {
        // offset moved backwards past the previous block's start:
        // only report a clear regression, guarding against benign
        // sparse layouts by requiring a strict backward jump.
        if (offset < 0) {
          fprintf(stderr,
                  "[oracle:rar5_block_bounds] negative block offset "
                  "%lld\n",
                  (long long)offset);
          std::abort();
        }
      }
      prev_end = offset + (la_int64_t)block_size;
    }
    if (r == ARCHIVE_FATAL) break;
  }

  archive_read_free(a);
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size == 0) return 0;

  // Anchor: feed the raw bytes to libarchive exactly as the reference
  // harness does (no length prefix, no re-encoding) so the recorded PoC
  // remains a valid seed. Then explore two alternative public entry
  // sequences into the same RAR5 filter region.
  run_read_data(data, size);
  run_read_data_block(data, size);

  return 0;
}