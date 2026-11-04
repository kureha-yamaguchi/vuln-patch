#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

#include "archive.h"
#include "archive_entry.h"

// Sibling-bug harness for the rar5 circular_memcpy / run_e8e9_filter
// heap-buffer-overflow family.
//
// The original crash reaches run_e8e9_filter via:
//   rar5_read_data_skip -> rar5_read_data -> uncompress_file ->
//   do_uncompress_file -> apply_filters -> run_filter -> run_e8e9_filter ->
//   circular_memcpy
// where rar5_read_data_skip was invoked *implicitly* from process_base_block
// (the "skip leftover data of previous file" path) during header parsing.
//
// That path is the one the existing set already walked (the reference harness
// loops archive_read_next_header + archive_read_data and the skip happens as a
// side-effect of advancing to the next header).
//
// This harness instead routes the SAME byte-shaped input into the region
// through a DIFFERENT public entry sequence:
//   * It explicitly calls archive_read_data_skip() (public API,
//     libarchive/archive_read.c:919 -> rar5_read_data_skip) between/after
//     header reads, exercising the solid-archive skip-extract path directly
//     rather than relying on the implicit skip inside process_base_block.
//   * It also drives archive_read_data_block() (a different data-pull entry
//     than archive_read_data()) so use_data/do_unpack is entered with a
//     different caller frame.
//
// Additionally it carries a metamorphic / consistency oracle on the public
// offset/size reporting of the data stream: any correct unpacker must report
// monotonically non-decreasing output offsets and must never claim to have
// produced a block that starts before the previously reported end. A filter
// that mis-sizes its window (the root cause here: block_start/block_length
// chosen so solid_offset+block_start+block_length overruns window_buf) can
// surface as a bogus offset even on builds where ASan does not fault.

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

struct archive *make_archive(Buffer *buffer) {
  struct archive *a = archive_read_new();
  if (!a) return nullptr;
  archive_read_support_filter_all(a);
  archive_read_support_format_all(a);
  if (archive_read_open(a, buffer, nullptr, reader_callback, nullptr) !=
      ARCHIVE_OK) {
    archive_read_free(a);
    return nullptr;
  }
  return a;
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Keep the PoC bytes-to-API mapping identical to the reference harness:
  // the raw (data, size) is the archive stream. No length prefix, no
  // re-encoding.
  if (size == 0) return 0;

  // --- Pass 1: explicit-skip-driven path -------------------------------
  // Drive headers, and for each entry explicitly request a data skip through
  // the PUBLIC archive_read_data_skip() entry. In solid rar5 archives this
  // forces the extract-and-dispose path (rar5_read_data_skip) which reaches
  // uncompress_file -> apply_filters -> run_filter, but with a call stack
  // rooted at the public skip API rather than at the implicit skip inside
  // process_base_block.
  {
    Buffer buffer = {data, size};
    struct archive *a = make_archive(&buffer);
    if (a) {
      struct archive_entry *entry = nullptr;
      int hdr_count = 0;
      while (hdr_count < 4096 &&
             archive_read_next_header(a, &entry) == ARCHIVE_OK) {
        ++hdr_count;
        // Explicitly skip this entry's data through the public API. This is
        // the sibling entry into rar5_read_data_skip / the filter region.
        int sr = archive_read_data_skip(a);
        if (sr == ARCHIVE_FATAL) break;
      }
      archive_read_free(a);
    }
  }

  // --- Pass 2: data_block-driven path with offset oracle ---------------
  // Fresh parse of the same bytes. Pull data through archive_read_data_block()
  // instead of archive_read_data(). Check that reported offsets never regress
  // and never overlap the previously reported region -- a relation any correct
  // unpacker upholds. A filter that writes/returns a window slice sized from
  // an out-of-range block_start/block_length can produce an offset that moves
  // backwards even when the raw read itself does not trip ASan.
  {
    Buffer buffer = {data, size};
    struct archive *a = make_archive(&buffer);
    if (a) {
      struct archive_entry *entry = nullptr;
      int hdr_count = 0;
      while (hdr_count < 4096 &&
             archive_read_next_header(a, &entry) == ARCHIVE_OK) {
        ++hdr_count;

        int64_t prev_end = -1;
        bool have_prev = false;
        int block_count = 0;

        const void *blk = nullptr;
        size_t blk_size = 0;
        int64_t blk_off = 0;
        int r;
        while (block_count < 100000 &&
               (r = archive_read_data_block(a, &blk, &blk_size, &blk_off)) ==
                   ARCHIVE_OK) {
          ++block_count;

          // Oracle: a reported block must not start before the end of the
          // previously reported block, and offset/size must not wrap.
          if (blk_off < 0) {
            fprintf(stderr,
                    "[oracle:rar5_negative_offset] data_block reported "
                    "negative offset %lld\n",
                    (long long)blk_off);
            std::abort();
          }
          if (blk_size > (size_t)(1u << 30)) {
            // Implausibly large single block from a bounded input stream;
            // indicates a mis-sized filter/window computation.
            fprintf(stderr,
                    "[oracle:rar5_huge_block] data_block reported size %zu "
                    "from %zu-byte archive\n",
                    blk_size, size);
            std::abort();
          }
          if (have_prev && blk_off < prev_end) {
            fprintf(stderr,
                    "[oracle:rar5_offset_regress] data_block offset %lld < "
                    "previous end %lld\n",
                    (long long)blk_off, (long long)prev_end);
            std::abort();
          }

          int64_t new_end;
          // Detect overflow when advancing the end cursor.
          if (__builtin_add_overflow(blk_off, (int64_t)blk_size, &new_end)) {
            fprintf(stderr,
                    "[oracle:rar5_offset_overflow] offset+size overflows: "
                    "off=%lld size=%zu\n",
                    (long long)blk_off, blk_size);
            std::abort();
          }
          prev_end = new_end;
          have_prev = true;
        }
        if (r == ARCHIVE_FATAL) break;
      }
      archive_read_free(a);
    }
  }

  return 0;
}