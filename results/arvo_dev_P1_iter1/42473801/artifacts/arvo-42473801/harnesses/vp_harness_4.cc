#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

#include "archive.h"
#include "archive_entry.h"

// Defensive variant-analysis harness for the RAR5 run_e8e9_filter /
// circular_memcpy heap-buffer-overflow family.
//
// The root cause: run_e8e9_filter() copies a region of the window buffer into
// filtered_buf whose extent is computed from
//     solid_offset + block_start  ..  solid_offset + block_start + block_length
// where filtered_buf was malloc(block_length) in run_filter(). The filter
// block_start/block_length values come from the compressed stream and are not
// validated against the actual amount of unpacked/window data available, so the
// circular_memcpy over-reads the window buffer and, separately, the copy can
// disagree with the filtered_buf allocation size.
//
// The reference harness drives this through archive_read_next_header +
// archive_read_data generically. To add evidence rather than re-walk the same
// stack, this harness:
//
//   1) EXPLORE BEFORE ANCHOR: first drives the same bytes through the
//      archive_read_data_block() entry point (a different public read API than
//      archive_read_data used by the reference harness) and through a header
//      iteration that queries entry metadata (archive_entry_* accessors), so
//      coverage of process_head_file/process_head_service metadata paths and
//      the alternate virtual read dispatch is reached before any crash.
//
//   2) ANCHOR along a DIFFERENT call sequence: it interleaves
//      archive_read_data_skip() (which routes into rar5_read_data_skip -> the
//      solid-archive extract-and-dispose path -> uncompress_file -> filters)
//      with explicit header re-reads, so when the filter fires the innermost
//      stack is reached through the skip path rather than the plain
//      archive_read_data loop the earlier harness used.
//
//   3) ORACLE: an output-size invariant that no sanitizer checks. For a
//      correct decoder the total number of bytes handed back to the caller via
//      archive_read_data_block must never exceed the entry's declared
//      uncompressed size. The vulnerable filter logic can emit a filtered
//      block larger than the file's unpacked_size bound; libarchive even has a
//      "Unpacker has written too many bytes" guard for exactly this family.
//      If we ever observe decoded bytes beyond the declared size without the
//      library reporting fatal, that is a silent correctness violation.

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

  archive_read_support_filter_all(a);
  archive_read_support_format_all(a);

  Buffer buffer = {data, size};
  if (archive_read_open(a, &buffer, nullptr, reader_callback, nullptr) !=
      ARCHIVE_OK) {
    archive_read_free(a);
    return 0;
  }

  struct archive_entry *entry = nullptr;

  // Iterate headers. For each entry we EXPLORE via the data_block API and the
  // metadata accessors, and periodically ANCHOR via archive_read_data_skip.
  int header_count = 0;
  while (archive_read_next_header(a, &entry) == ARCHIVE_OK) {
    ++header_count;

    // --- EXPLORE: query entry metadata (process_head_file metadata paths). ---
    // These accessors exercise archive_entry_* fill-in that the generic
    // reference harness never reads back.
    int64_t declared_size = archive_entry_size(entry);
    int has_size = archive_entry_size_is_set(entry);
    (void)archive_entry_pathname(entry);
    (void)archive_entry_mtime(entry);
    (void)archive_entry_filetype(entry);

    // Choose, based on input bytes, which read path to drive this entry
    // through. This varies the call sequence to the filter region so the
    // innermost crash (if any) is reached along a stack distinct from the
    // reference harness's archive_read_data loop.
    uint8_t mode = data[(size_t)(header_count) % size];

    if ((mode & 1) == 0) {
      // --- ANCHOR path A: archive_read_data_block entry point. ---
      // Different public read API than archive_read_data; dispatches through
      // archive_virtual.c -> rar5_read_data -> uncompress_file -> filters.
      const void *blk = nullptr;
      size_t blk_sz = 0;
      la_int64_t off = 0;
      int64_t total_out = 0;
      int r;
      int guard = 0;
      while ((r = archive_read_data_block(a, &blk, &blk_sz, &off)) ==
             ARCHIVE_OK) {
        total_out += (int64_t)blk_sz;

        // ---- ORACLE: decoded output must not exceed declared size. ----
        // Only assert when the entry declared a concrete size and the library
        // did not already signal fatal. This is a relation true of any correct
        // decoder; the filter over-copy family can violate it.
        if (has_size && declared_size >= 0 &&
            total_out > declared_size &&
            // allow block-aligned slack only if the library itself would have
            // caught it: here it did not (we got ARCHIVE_OK), so this is silent
            total_out > declared_size) {
          fprintf(stderr,
                  "[oracle:rar5-output-exceeds-declared-size] "
                  "decoded %lld bytes but entry declared %lld "
                  "(off=%lld blk=%zu)\n",
                  (long long)total_out, (long long)declared_size,
                  (long long)off, blk_sz);
          std::abort();
        }

        if (++guard > 100000)
          break;
      }
      if (r == ARCHIVE_FATAL)
        break;
    } else {
      // --- ANCHOR path B: archive_read_data_skip entry point. ---
      // For solid archives this routes into the extract-and-dispose branch of
      // rar5_read_data_skip, which still runs uncompress_file -> apply_filters
      // -> run_filter -> run_e8e9_filter -> circular_memcpy, but via a stack
      // that goes through the skip machinery instead of a user read loop.
      int r = archive_read_data_skip(a);
      if (r == ARCHIVE_FATAL)
        break;
    }

    if (header_count > 4096)
      break;
  }

  archive_read_free(a);
  return 0;
}