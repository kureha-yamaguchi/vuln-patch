#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

#include "archive.h"
#include "archive_entry.h"

// Sibling-bug harness for the RAR5 filter heap-buffer-overflow root cause.
//
// Root cause (from the crash report): run_e8e9_filter / run_filter size the
// output buffer with malloc(flt->block_length) and then copy a region defined
// by solid_offset + block_start .. + block_length out of window_buf via
// circular_memcpy, WITHOUT verifying that that region actually lies within the
// window buffer that init_unpack() allocated. A filter whose block_start /
// block_length run past the real window produces an out-of-bounds READ.
//
// The already-covered path reaches the fault through rar5_read_data_skip() ->
// uncompress_file() (the "solid archive skip" extraction path). To add new
// evidence we drive the SAME input shape through DIFFERENT public entry
// points and call sequences into the rar5 reader, so that the stack into the
// filter machinery differs:
//
//   - archive_read_data_block()  (instead of archive_read_data())
//   - archive_read_data_skip()   explicitly, interleaved with header reads
//   - re-entrant / repeated next_header + data calls
//
// All of these funnel into do_unpack()->uncompress_file()->apply_filters(),
// but via use_data()/do_unpack() reached from rar5_read_data() invoked by
// archive_read_data_block / archive_read_data rather than exclusively from
// rar5_read_data_skip's solid-skip loop. We additionally install a metamorphic
// oracle: the number of bytes a correct unpacker reports via read_data must
// never exceed the declared unpacked size of the entry (last_write_ptr
// overrun is exactly what the filter OOB corresponds to at the API boundary).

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

// Run one full read loop over the input, choosing between data reading modes.
// mode: 0 -> archive_read_data, 1 -> archive_read_data_block,
//       2 -> alternate skip / data
static void run_once(const uint8_t *buf, size_t len, int mode) {
  struct archive *a = archive_read_new();
  if (!a) return;

  archive_read_support_filter_all(a);
  archive_read_support_format_all(a);

  Buffer buffer = {buf, len};
  if (archive_read_open(a, &buffer, NULL, reader_callback, NULL) != ARCHIVE_OK) {
    archive_read_free(a);
    return;
  }

  std::vector<uint8_t> data_buffer(64 * 1024, 0);
  struct archive_entry *entry = NULL;

  int header_count = 0;
  while (archive_read_next_header(a, &entry) == ARCHIVE_OK) {
    if (++header_count > 4096) break;  // keep bounded

    // Declared size for the metamorphic oracle (may be unset -> <0).
    int64_t declared = -1;
    if (archive_entry_size_is_set(entry)) {
      declared = archive_entry_size(entry);
    }

    int64_t total_delivered = 0;

    if (mode == 0) {
      // Classic archive_read_data path.
      la_ssize_t r;
      int guard = 0;
      while ((r = archive_read_data(a, data_buffer.data(),
                                    data_buffer.size())) > 0) {
        total_delivered += (int64_t)r;
        if (++guard > 1 << 20) break;
        // Oracle: delivered bytes must not exceed a sane declared size.
        if (declared >= 0 && total_delivered > declared) {
          fprintf(stderr,
                  "[oracle:rar5_overdeliver] archive_read_data delivered %lld "
                  "bytes > declared entry size %lld\n",
                  (long long)total_delivered, (long long)declared);
          std::abort();
        }
      }
      if (r == ARCHIVE_FATAL) break;
    } else if (mode == 1) {
      // Alternative entry point: archive_read_data_block feeds the same
      // rar5_read_data -> do_unpack -> uncompress_file -> apply_filters chain,
      // but through a different public API, so the call stack to the filter
      // differs from the already-covered rar5_read_data_skip path.
      const void *blk;
      size_t blk_sz;
      la_int64_t off;
      int r;
      int guard = 0;
      while ((r = archive_read_data_block(a, &blk, &blk_sz, &off)) ==
             ARCHIVE_OK) {
        total_delivered += (int64_t)blk_sz;
        if (++guard > 1 << 20) break;
        if (declared >= 0 && total_delivered > declared) {
          fprintf(stderr,
                  "[oracle:rar5_overdeliver_block] data_block delivered %lld "
                  "bytes > declared entry size %lld\n",
                  (long long)total_delivered, (long long)declared);
          std::abort();
        }
      }
      if (r == ARCHIVE_FATAL) break;
    } else {
      // Interleaved: pull one data block, then force a skip of the remainder.
      // This exercises rar5_read_data (via data_block) followed by the
      // solid-skip extraction loop within the SAME entry, a call ordering the
      // generic harness does not produce.
      const void *blk;
      size_t blk_sz;
      la_int64_t off;
      int r = archive_read_data_block(a, &blk, &blk_sz, &off);
      if (r == ARCHIVE_OK) {
        total_delivered += (int64_t)blk_sz;
      }
      // Now explicitly skip; in solid archives this re-enters the unpacker.
      int sret = archive_read_data_skip(a);
      if (sret == ARCHIVE_FATAL) break;
    }
  }

  archive_read_free(a);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size == 0) return 0;

  // Keep the PoC bytes-to-API mapping identical to the reference harness:
  // the entire (data, size) buffer is the archive image. We only choose which
  // data-reading mode to drive it through, derived from a single selector byte
  // that we DO NOT strip from the image (the reference harness passes the whole
  // buffer; we preserve that so the recorded PoC stays valid). The selector is
  // taken from the fuzzer-controlled tail only to vary the path across runs.
  int mode = (int)(data[size - 1] % 3);

  // Primary exploration: route the same image through a non-default entry point
  // so the stack into the filter region differs from the covered path.
  run_once(data, size, mode);

  // Also exercise the block-reading entry point unconditionally for the PoC
  // anchor (mode may have selected something else), giving a second distinct
  // call sequence over the same parsed state in a fresh archive context.
  if (mode != 1) {
    run_once(data, size, 1);
  }

  return 0;
}