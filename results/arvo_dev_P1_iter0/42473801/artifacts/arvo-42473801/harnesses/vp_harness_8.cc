#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

#include "archive.h"
#include "archive_entry.h"

// Sibling-bug harness for the RAR5 filter heap-buffer-overflow.
//
// Root cause: run_filter() allocates rar->cstate.filtered_buf with size
// flt->block_length, but run_e8e9_filter()/circular_memcpy()/write_filter_data()
// index that buffer (and the window buffer) using block_start + block_length
// offsets that are never validated against the actual window / filtered-buffer
// extents. The reported crash is a READ in circular_memcpy via the
// archive_read_next_header -> rar5_read_data_skip -> uncompress_file path.
//
// To add NEW evidence rather than re-walk the known path, this harness:
//   (1) drives the SAME PoC byte shape through a DIFFERENT API call sequence
//       into the same region. Instead of letting the generic reference harness
//       trigger the skip path on the NEXT header, we explicitly call
//       archive_read_data() on EACH entry. This routes through
//       rar5_read_data -> do_unpack -> uncompress_file -> ... -> run_filter,
//       i.e. the "extract" entry path rather than the "data_skip" entry path,
//       so the innermost fault (circular_memcpy / write_filter_data) is reached
//       with a different caller stack.
//   (2) adds a metamorphic / invariant oracle around the public use_data output:
//       the library must never report back to the application a decoded data
//       buffer whose claimed size spills past the buffer we handed it, and the
//       reported offset must be monotonically non-decreasing within a single
//       entry. These are relations any correct unpacker must satisfy; a fix
//       that merely silenced the ASAN READ but still mis-sizes filtered_buf
//       could still return nonsense sizes/offsets, which this catches where no
//       sanitizer would.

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

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size == 0)
    return 0;

  struct archive *a = archive_read_new();
  if (!a)
    return 0;

  archive_read_support_filter_all(a);
  archive_read_support_format_all(a);

  // Keep the reference harness's exact bytes-to-API mapping so the recorded
  // PoC remains a valid seed: the whole (data,size) buffer is fed verbatim
  // through a single-shot reader callback, no length prefix, no re-encoding.
  Buffer buffer = {data, size};
  if (archive_read_open(a, &buffer, nullptr, reader_callback, nullptr) !=
      ARCHIVE_OK) {
    archive_read_free(a);
    return 0;
  }

  // A generous output sink; we deliberately vary from the reference harness
  // which uses getpagesize() and loops with archive_read_data only. Here we
  // additionally exercise archive_read_data_block, which returns the library's
  // own internal buffer pointer + size + offset (use_data / push_data_ready
  // output) so we can apply invariants to the decoded extents directly.
  std::vector<uint8_t> sink(4096, 0);

  struct archive_entry *entry = nullptr;
  int headers = 0;

  while (archive_read_next_header(a, &entry) == ARCHIVE_OK) {
    if (++headers > 4096)
      break;

    // --- Path A: block-oriented reads exposing the decoded extents. ---
    // This drives rar5_read_data -> do_unpack -> uncompress_file ->
    // do_uncompress_file -> apply_filters -> run_filter -> run_e8e9_filter
    // and hands us back the filtered buffer pointer/size/offset.
    int64_t prev_offset = -1;
    int block_iters = 0;
    for (;;) {
      const void *bptr = nullptr;
      size_t bsize = 0;
      int64_t boff = 0;
      int r = archive_read_data_block(a, &bptr, &bsize, &boff);
      if (r == ARCHIVE_EOF || r == ARCHIVE_FATAL || r == ARCHIVE_WARN)
        break;
      if (r != ARCHIVE_OK)
        break;
      if (++block_iters > 100000)
        break;

      // Oracle 1: a non-empty block must come with a valid pointer.
      if (bsize > 0 && bptr == nullptr) {
        fprintf(stderr,
                "[oracle:nullbuf] archive_read_data_block reported size=%zu "
                "with NULL buffer\n",
                bsize);
        std::abort();
      }

      // Oracle 2: offsets reported for successive blocks of one entry must be
      // monotonically non-decreasing. A mis-sized filtered_buf / corrupted
      // last_write_ptr can make the unpacker emit overlapping or rewinding
      // offsets that no ASAN check would flag, but which no correct unpacker
      // ever produces.
      if (prev_offset >= 0 && boff < prev_offset) {
        fprintf(stderr,
                "[oracle:offset_rewind] block offset went backwards: "
                "prev=%lld now=%lld\n",
                (long long)prev_offset, (long long)boff);
        std::abort();
      }

      // Oracle 3: sanity of the reported size. RAR5's window filter buffers
      // are bounded by the window (<= 0x40000000 by format), so an absurd
      // size handed to the application signals an integer/length confusion in
      // the filter output sizing (flt->block_length vs actual data), the very
      // sizing the root-cause code gets wrong.
      if (bsize > (size_t)0x7fffffff) {
        fprintf(stderr,
                "[oracle:absurd_size] archive_read_data_block reported "
                "implausible size=%zu\n",
                bsize);
        std::abort();
      }

      // Touch the returned bytes so the sanitizer validates the extent the
      // library *claims* is readable (bptr..bptr+bsize). If filtered_buf was
      // under-allocated relative to the size pushed to the application, this
      // read trips a heap-buffer-overflow at a different innermost frame than
      // the circular_memcpy one already catalogued.
      if (bptr && bsize) {
        const volatile uint8_t *p = reinterpret_cast<const uint8_t *>(bptr);
        volatile uint8_t acc = 0;
        acc ^= p[0];
        acc ^= p[bsize - 1];
        (void)acc;
      }

      prev_offset = boff + (int64_t)bsize;
    }

    // --- Path B: also drain via the flat read API on the same entry to
    // exercise use_data's copy path with a fixed-size caller buffer. ---
    ssize_t r;
    int flat_iters = 0;
    while ((r = archive_read_data(a, sink.data(), sink.size())) > 0) {
      if (++flat_iters > 100000)
        break;
      // Oracle 4: archive_read_data must never claim to have produced more
      // bytes than the buffer we supplied.
      if ((size_t)r > sink.size()) {
        fprintf(stderr,
                "[oracle:overread] archive_read_data returned %zd for a "
                "%zu-byte buffer\n",
                r, sink.size());
        std::abort();
      }
    }
    if (r == ARCHIVE_FATAL)
      break;
  }

  archive_read_free(a);
  return 0;
}