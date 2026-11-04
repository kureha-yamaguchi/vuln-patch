#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "archive.h"
#include "archive_entry.h"

// Reader callback matching the reference harness's bytes-to-API mapping:
// hand the whole (data,size) buffer to libarchive in one shot.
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
  // Keep the PoC bytes meaningful: pass them straight through, no re-encoding.
  if (size == 0)
    return 0;

  // Use one leading byte purely to vary the driving strategy, but still feed
  // the ENTIRE (data,size) buffer unchanged to the reader callback so the
  // recorded PoC maps straight through. We derive the mode from size parity
  // instead of consuming a byte, to avoid mutating the input mapping.
  const int mode = (int)(size & 3);

  struct archive *a = archive_read_new();
  if (!a)
    return 0;

  archive_read_support_filter_all(a);
  // Restrict to rar5 so mutations stay in the targeted region more often,
  // while still accepting the PoC (which is a RAR5 archive).
  archive_read_support_format_rar5(a);

  Buffer buffer = {data, size};
  if (archive_read_open(a, &buffer, NULL, reader_callback, NULL) != ARCHIVE_OK) {
    archive_read_free(a);
    return 0;
  }

  struct archive_entry *entry = NULL;

  while (1) {
    int ret = archive_read_next_header(a, &entry);
    if (ret == ARCHIVE_EOF || ret == ARCHIVE_FATAL)
      break;
    if (ret == ARCHIVE_RETRY)
      continue;

    // NEW ROUTE: drive decompression via archive_read_data_block(), the
    // lower-level public entry point. This goes through rar5_read_data ->
    // do_unpack -> uncompress_file -> do_uncompress_file -> process_block ->
    // do_uncompress_block -> decode_number -> read_bits_16 WITHOUT the posix
    // read buffering layer that archive_read_data() interposes.
    //
    // It also bypasses archive_read_data()'s internal
    // "out-of-order sparse blocks" guard, so we replicate that invariant here
    // as a metamorphic oracle: within a single entry the reported offsets must
    // be monotonically non-decreasing. Any correct format reader satisfies
    // this; a reader that produces decreasing offsets (e.g. because a bogus
    // decoded length/distance corrupted the window accounting) is reporting
    // inconsistent state even if it never overflows a buffer.
    int64_t last_offset = -1;
    int block_iters = 0;

    while (block_iters++ < 100000) {
      const void *blk = NULL;
      size_t blk_size = 0;
      int64_t blk_offset = 0;

      int r = archive_read_data_block(a, &blk, &blk_size, &blk_offset);
      if (r == ARCHIVE_EOF)
        break;
      if (r == ARCHIVE_RETRY)
        continue;
      if (r < ARCHIVE_OK) /* ARCHIVE_WARN is >= 0 and OK */
        break;

      // Oracle: offsets must not travel backwards within one entry.
      if (last_offset >= 0 && blk_offset < last_offset) {
        fprintf(stderr,
                "[oracle:rar5_block_offset_monotonic] block offset went "
                "backwards: prev=%lld now=%lld\n",
                (long long)last_offset, (long long)blk_offset);
        std::abort();
      }

      // Oracle: a returned block with nonzero size must have a non-null
      // buffer pointer. A correct reader never claims bytes it cannot hand
      // back.
      if (blk_size > 0 && blk == NULL) {
        fprintf(stderr,
                "[oracle:rar5_block_null_with_size] blk_size=%zu but buffer "
                "is NULL\n",
                blk_size);
        std::abort();
      }

      // Touch the returned bytes so sanitizers see any over-read in the
      // handed-back window region.
      if (blk_size > 0 && blk != NULL) {
        const volatile uint8_t *p = (const volatile uint8_t *)blk;
        volatile uint8_t sink = 0;
        sink ^= p[0];
        sink ^= p[blk_size - 1];
        (void)sink;
      }

      last_offset = blk_offset + (int64_t)blk_size;
    }

    // Depending on mode, also exercise the skip route (rar5_read_data_skip)
    // after block reads, forcing do_unpack through its skip-mode paths for the
    // remainder of any entry. This drives the same decode machinery along a
    // different caller chain than the accepted harnesses' plain
    // archive_read_data loop.
    if (mode == 1 || mode == 3) {
      archive_read_data_skip(a);
    }
  }

  archive_read_free(a);
  return 0;
}