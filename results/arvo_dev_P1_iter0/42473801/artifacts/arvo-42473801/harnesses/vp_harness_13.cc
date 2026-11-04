#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>
#include <unistd.h>

#include "archive.h"
#include "archive_entry.h"

// Sibling-probing harness for the RAR5 e8e9 / circular_memcpy OOB.
//
// Root cause: run_e8e9_filter / run_filter size rar->cstate.filtered_buf with
// malloc(flt->block_length), while circular_memcpy copies the range
//   [solid_offset + block_start, solid_offset + block_start + block_length)
// out of the *window* into filtered_buf without validating that those window
// indices (masked by window_mask) stay within the allocated window, nor that
// filtered_buf is large enough for the copied span.  The crash was observed
// via the normal read_next_header -> read_data_skip -> uncompress path on a
// solid archive.
//
// This harness drives the SAME input shape but through a DIFFERENT public
// call sequence into the region: instead of letting read_next_header's
// implicit skip-of-previous-data trigger the decompression, we explicitly
// enumerate headers and call archive_read_data_block()/archive_read_data()
// on every entry, and we also force archive_read_data_skip() interleaved.
// This exercises do_unpack/use_data/rar5_read_data entry ordering distinct
// from the recorded PoC's implicit skip path, so a fault here reaches the
// filter region along a stack the original crash did not walk.
//
// It also adds a metamorphic/consistency oracle on archive_read_data_block:
// the library must never report an offset+size that regresses below the
// previously returned high-water mark in a way that is internally
// inconsistent (negative offset, absurd size), a relation true of any
// correct unpacker regardless of the specific fix.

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

  // Keep the reference harness's bytes-to-API mapping intact: the whole
  // (data, size) blob is the archive image, passed through the memory reader
  // callback with no re-encoding and no length prefix.  This preserves the
  // recorded PoC as a valid seed.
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

  // Use the first byte to pick an exploration "mode" so the fuzzer can steer
  // between distinct call sequences into the decompressor, all of which route
  // the same parsed state into the filter region differently than the PoC.
  const uint8_t mode = data[0] & 0x03;

  struct archive_entry *entry = nullptr;
  int header_count = 0;

  // Track block-level offsets across data_block calls for the oracle.
  int64_t prev_offset_end = 0;
  bool have_prev = false;

  while (archive_read_next_header(a, &entry) == ARCHIVE_OK) {
    if (++header_count > 4096)
      break;

    switch (mode) {
      case 0: {
        // Mode 0: explicit per-entry archive_read_data_block() loop. This is a
        // distinct public entry (archive_virtual.c:archive_read_data_block ->
        // rar5_read_data) from the implicit skip path in the PoC. It drives
        // do_unpack/use_data directly for the current entry.
        const void *blk = nullptr;
        size_t blk_sz = 0;
        la_int64_t blk_off = 0;
        int r;
        int iter = 0;
        while ((r = archive_read_data_block(a, &blk, &blk_sz, &blk_off)) ==
               ARCHIVE_OK) {
          // Consistency oracle: a correct unpacker never yields a negative
          // offset, and the reported block must not claim to live before the
          // start of the stream. No sanitizer checks this relation.
          if (blk_off < 0) {
            fprintf(stderr,
                    "[oracle:rar5_negative_block_offset] offset=%lld size=%zu\n",
                    (long long)blk_off, blk_sz);
            std::abort();
          }
          if (have_prev && blk_sz > 0 &&
              blk_off + (la_int64_t)blk_sz < 0) {
            fprintf(stderr,
                    "[oracle:rar5_block_span_overflow] off=%lld size=%zu\n",
                    (long long)blk_off, blk_sz);
            std::abort();
          }
          prev_offset_end = blk_off + (la_int64_t)blk_sz;
          have_prev = true;
          if (++iter > 100000)
            break;
        }
        if (r == ARCHIVE_FATAL)
          goto done;
        break;
      }

      case 1: {
        // Mode 1: alternate archive_read_data() and archive_read_data_skip()
        // on the same entry. Re-entrant / interleaved use of the unpacker
        // exercises rar5_read_data and rar5_read_data_skip in an order the
        // generic harness never produces.
        std::vector<uint8_t> buf(getpagesize(), 0);
        ssize_t r = archive_read_data(a, buf.data(), buf.size());
        if (r > 0) {
          // Skip the remaining data for this entry via the public API, pushing
          // through rar5_read_data_skip -> rar5_read_data for solid archives.
          archive_read_data_skip(a);
        } else if (r == ARCHIVE_FATAL) {
          goto done;
        }
        break;
      }

      case 2: {
        // Mode 2: immediately skip every entry (no data reads). For solid
        // archives rar5_read_data_skip still decompresses, reaching the filter
        // region, but with last_write_ptr / write_ptr state driven purely by
        // skip accounting -- a different state than the data-read path.
        int r = archive_read_data_skip(a);
        if (r == ARCHIVE_FATAL)
          goto done;
        break;
      }

      default: {
        // Mode 3: drain with a tiny buffer to force many small
        // rar5_read_data / use_data iterations, stressing the window/filtered
        // buffer boundary handling with maximal fragmentation.
        uint8_t small[7];
        ssize_t r;
        int iter = 0;
        while ((r = archive_read_data(a, small, sizeof(small))) > 0) {
          if (++iter > 200000)
            break;
        }
        if (r == ARCHIVE_FATAL)
          goto done;
        break;
      }
    }
  }

done:
  archive_read_free(a);
  return 0;
}