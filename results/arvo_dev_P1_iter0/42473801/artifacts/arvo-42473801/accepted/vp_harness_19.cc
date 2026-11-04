#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>
#include <unistd.h>

#include "archive.h"
#include "archive_entry.h"

// Sibling-bug harness for the rar5 filter heap-buffer-overflow root cause.
//
// Root cause (from the crash report): run_e8e9_filter / run_filter size the
// output buffer (rar->cstate.filtered_buf = malloc(flt->block_length)) and then
// circular_memcpy copies [solid_offset + block_start, solid_offset +
// block_start + block_length) out of the window buffer. The code trusts that
// the filter's block_start/block_length (parsed from the archive) stay inside
// the allocated window_buf (sized by init_unpack) and the filtered_buf. A
// crafted archive makes those ranges inconsistent -> OOB read in memcpy.
//
// The original set already found the heap-buffer-overflow via the straight
// read_next_header -> read_data path. To add NEW evidence we:
//
//   1) Drive the SAME PoC byte mapping (reader callback over (data,size)) so
//      the seed still anchors the rar5 filter path.
//
//   2) Diverge the call SEQUENCE: instead of read_data in a tight loop, we
//      alternate read_next_header / read_data_skip / read_data_block, and
//      issue extra read_next_header calls after data is partially consumed.
//      This exercises process_base_block -> rar5_read_data_skip (solid-archive
//      skip extraction path) and process_head_service -> rar5_read_data_skip,
//      which are the alternate routes into do_uncompress_file/apply_filters
//      that the original straight-line harness did not walk. The stack into
//      circular_memcpy therefore differs.
//
//   3) Add a metamorphic / invariant oracle around the public offset/size
//      accounting that no sanitizer checks: the byte offset reported by
//      archive_read_data_block must be monotonically non-decreasing and the
//      total delivered size must never exceed the entry's declared size. A
//      filter that writes a block_length larger than the window it was sized
//      from would surface here as a non-monotone / over-long delivery even if
//      a future fix clamps the memcpy instead of fixing the accounting.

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

static void run_mode(const uint8_t *data, size_t size, int mode) {
  struct archive *a = archive_read_new();
  if (!a)
    return;

  archive_read_support_filter_all(a);
  archive_read_support_format_all(a);

  Buffer buffer = {data, size};
  if (archive_read_open(a, &buffer, NULL, reader_callback, NULL) != ARCHIVE_OK) {
    archive_read_free(a);
    return;
  }

  struct archive_entry *entry;
  int headers = 0;

  while (archive_read_next_header(a, &entry) == ARCHIVE_OK) {
    if (++headers > 64)
      break;

    la_int64_t declared_size = archive_entry_size(entry);
    int has_size = archive_entry_size_is_set(entry);

    switch (mode & 3) {
      case 0: {
        // Skip path: drives rar5_read_data_skip (solid -> extract-and-dump),
        // which re-enters uncompress_file / apply_filters without a user
        // read_data buffer. Different entry into the filter region.
        archive_read_data_skip(a);
        break;
      }
      case 1: {
        // read_data_block with offset/size accounting oracle.
        const void *buff;
        size_t blk;
        la_int64_t off;
        la_int64_t prev_off = -1;
        la_int64_t total = 0;
        int r;
        int iters = 0;
        while ((r = archive_read_data_block(a, &buff, &blk, &off)) ==
               ARCHIVE_OK) {
          if (++iters > 4096)
            break;

          // Invariant: offsets reported by the unpacker must be
          // non-decreasing. A filter whose block_start/block_length escape
          // the window buffer corrupts last_write_ptr bookkeeping and can
          // make the delivered offset jump backwards — true of no correct
          // implementation.
          if (off < prev_off) {
            fprintf(stderr,
                    "[oracle:rar5_offset_monotone] data block offset went "
                    "backwards: %lld after %lld\n",
                    (long long)off, (long long)prev_off);
            std::abort();
          }
          prev_off = off;

          total += (la_int64_t)blk;

          // Invariant: total delivered content must not exceed the declared
          // uncompressed size (when the entry declares one). The crash stems
          // from block_length being inconsistent with the allocated window;
          // the same inconsistency shows up here as over-delivery.
          if (has_size && declared_size >= 0 && total > declared_size) {
            fprintf(stderr,
                    "[oracle:rar5_oversize] delivered %lld bytes > declared "
                    "entry size %lld\n",
                    (long long)total, (long long)declared_size);
            std::abort();
          }
        }
        break;
      }
      case 2: {
        // Classic read_data loop but interleaved: read a bit, then force a
        // new header read mid-stream so the skip-of-remainder path in
        // _archive_read_next_header2 (-> archive_read_data_skip ->
        // rar5_read_data_skip) is exercised with partial state.
        std::vector<uint8_t> dbuf(4096, 0);
        ssize_t r = archive_read_data(a, dbuf.data(), dbuf.size());
        if (r == ARCHIVE_FATAL)
          return archive_read_free(a), void();
        // Do not drain fully; loop back to next header to trigger the
        // mid-stream data-skip path.
        break;
      }
      case 3: {
        // Full drain to completion, like the reference, but we keep iterating
        // headers afterwards (re-entrant header reads over solid state).
        std::vector<uint8_t> dbuf(getpagesize() > 0 ? getpagesize() : 4096, 0);
        ssize_t r;
        int iters = 0;
        while ((r = archive_read_data(a, dbuf.data(), dbuf.size())) > 0) {
          if (++iters > 4096)
            break;
        }
        if (r == ARCHIVE_FATAL)
          return archive_read_free(a), void();
        break;
      }
    }
  }

  archive_read_free(a);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size == 0)
    return 0;

  // Keep the reference harness's bytes-to-API mapping intact: the whole
  // (data,size) buffer is fed verbatim to the reader callback. We only vary
  // the *call sequence* (mode) so the PoC still anchors the rar5 filter path
  // while reaching circular_memcpy along stacks the original harness never
  // walked (skip / data_block / interleaved header reads).

  // Derive the mode cheaply from the trailing byte so mutations explore all
  // modes, but mode 3 (closest to the reference drain) runs for the pristine
  // PoC-shaped inputs too.
  int mode = (int)(data[size - 1] & 3);

  run_mode(data, size, mode);

  // Also always run the skip-oriented path (mode 0) so every input exercises
  // the alternate rar5_read_data_skip entry into apply_filters, regardless of
  // the derived mode above.
  if (mode != 0)
    run_mode(data, size, 0);

  return 0;
}