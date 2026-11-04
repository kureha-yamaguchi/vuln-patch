#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

#include "archive.h"
#include "archive_entry.h"

// Sibling-bug harness for the RAR5 e8e9 filter / circular_memcpy overflow.
//
// The original PoC was driven through the generic reference harness that calls
// archive_read_next_header() + archive_read_data() in a loop.  The root cause
// lives in run_e8e9_filter()/circular_memcpy(): a filter descriptor
// (block_start + block_length) is used to copy from the sliding window without
// validating that the requested range actually fits the window that was
// allocated by init_unpack().  The crash was observed through the
// rar5_read_data_skip() path (process_base_block skips leftover data for a
// previous entry).
//
// Here we route the SAME input shape through a DIFFERENT entry point / call
// sequence of the same region:
//
//   * We use archive_read_data_block() instead of archive_read_data(), which
//     enters do_unpack()/uncompress_file() through a different public virtual
//     method (archive_read_data_block -> _archive_read_data_block), so the
//     stack that reaches apply_filters()/run_filter()/circular_memcpy() differs
//     from the already-covered rar5_read_data path.
//
//   * We deliberately do NOT drain every entry's data before advancing; we let
//     the next header request force rar5_read_data_skip() to run the unpacker
//     in solid mode, exercising the skip-driven filter application too.
//
//   * We add a metamorphic / invariant oracle on the offsets reported by
//     archive_read_data_block().  For any correct reader the reported logical
//     offset must be monotonically non-decreasing and the amount of data
//     returned must not make (offset + size) run backwards.  A fix that merely
//     clamps the filter range (instead of rejecting the malformed block) could
//     silently emit overlapping / rewinding windows; that is a wrong-output
//     bug no sanitizer would catch, so we report it with a tagged oracle.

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
  if (size == 0)
    return 0;

  struct archive *a = archive_read_new();
  if (!a)
    return 0;

  // Keep the PoC's bytes-to-API mapping identical to the reference harness:
  // feed (data, size) verbatim as the whole archive stream.
  archive_read_support_filter_all(a);
  archive_read_support_format_all(a);

  Buffer buffer = {data, size};
  if (archive_read_open(a, &buffer, nullptr, reader_callback, nullptr) !=
      ARCHIVE_OK) {
    archive_read_free(a);
    return 0;
  }

  struct archive_entry *entry = nullptr;
  int header_count = 0;

  // Invariant tracking across all blocks of all entries.
  int64_t prev_block_end = 0;      // highest (offset+size) seen so far
  bool have_prev = false;

  while (archive_read_next_header(a, &entry) == ARCHIVE_OK) {
    if (++header_count > 4096)
      break;

    // Drive data extraction through archive_read_data_block() -- a different
    // public entry into do_unpack()/uncompress_file()/apply_filters() than the
    // archive_read_data() loop the original PoC used.
    const void *block = nullptr;
    size_t block_size = 0;
    int64_t offset = 0;

    int blocks = 0;
    int r;
    while ((r = archive_read_data_block(a, &block, &block_size, &offset)) ==
           ARCHIVE_OK) {
      // Offsets reported by any correct reader must be monotonically
      // non-decreasing, and a non-empty block must not describe a logical
      // region that ends before a region we already fully delivered.
      if (block_size > 0) {
        if (offset < 0) {
          fprintf(stderr,
                  "[oracle:rar5_negative_offset] block offset=%lld < 0\n",
                  (long long)offset);
          std::abort();
        }

        // (offset + block_size) must not overflow into negative territory.
        int64_t block_end;
        if (__builtin_add_overflow(offset, (int64_t)block_size, &block_end)) {
          fprintf(stderr,
                  "[oracle:rar5_offset_overflow] offset=%lld size=%zu "
                  "overflow\n",
                  (long long)offset, block_size);
          std::abort();
        }

        if (have_prev && offset < prev_block_end &&
            block_end <= prev_block_end) {
          // A fully-rewound, fully-overlapping block: the reader handed back
          // data for a logical range it already finished emitting. A correct
          // RAR5 unpacker produces a strictly forward-moving window; a clamp-
          // only "fix" of the filter range could produce exactly this.
          fprintf(stderr,
                  "[oracle:rar5_rewind] block [%lld,%lld) fully precedes "
                  "already-delivered end %lld\n",
                  (long long)offset, (long long)block_end,
                  (long long)prev_block_end);
          std::abort();
        }

        if (block_end > prev_block_end) {
          prev_block_end = block_end;
          have_prev = true;
        }
      }

      if (++blocks > 100000)
        break;
    }

    if (r == ARCHIVE_FATAL)
      break;
    // On ARCHIVE_EOF / ARCHIVE_WARN for this entry we simply advance; by NOT
    // always draining we let the next header force rar5_read_data_skip() to
    // run the unpacker (solid archives), exercising the skip-driven filter
    // path into the same region.
  }

  archive_read_free(a);
  return 0;
}