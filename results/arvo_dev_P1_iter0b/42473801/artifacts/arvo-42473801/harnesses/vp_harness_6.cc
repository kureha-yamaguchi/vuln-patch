#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>
#include <unistd.h>

#include "archive.h"
#include "archive_entry.h"

// Defensive variant-analysis harness for the RAR5 e8e9 / circular_memcpy
// heap-buffer-overflow. The recorded PoC is seeded as the first input and
// flows through the SAME public bytes-to-API mapping as the reference harness
// (reader_callback hands (data,size) to the reader directly, no re-encoding).
//
// To add evidence rather than re-walk the known path, this harness diverges in
// two ways:
//   1) It drives the SAME parsed state through the data-block API
//      (archive_read_data_block) and through header re-entry / skip paths,
//      rather than only archive_read_data into a fixed page buffer. This gives
//      the fault a different call stack (do_unpack / rar5_read_data_skip entry
//      via process_base_block vs the use_data/push path), probing whether the
//      filter range / window_mask assumption is violated along a sibling route.
//   2) It installs a metamorphic/consistency oracle on the public API: the
//      (buff,size,offset) tuple returned by archive_read_data_block must be
//      self-consistent (offset monotonically non-decreasing, size bytes
//      actually readable), which is true of ANY correct unpacker regardless of
//      the internal filter bookkeeping. A fix that merely clamps the overflow
//      but leaves the offset/size relation inconsistent would be caught here
//      where no sanitizer fires.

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

// Touch the returned buffer so ASan validates that `size` bytes are really
// mapped; returns a cheap checksum so the read isn't optimized away.
uint64_t touch(const void *p, size_t n) {
  const uint8_t *b = reinterpret_cast<const uint8_t *>(p);
  uint64_t acc = 0;
  for (size_t i = 0; i < n; i++) acc += b[i];
  return acc;
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Same bytes-to-API mapping as the reference target: pass (data,size)
  // straight to the memory reader. No length prefix, no re-encoding.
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
  int hdr_ret;
  int header_count = 0;

  // Diverge from the reference harness by alternating the data-consumption
  // mode per header. The reference always used archive_read_data into a fixed
  // page buffer; here we additionally exercise archive_read_data_block (the
  // do_unpack path) and the implicit read-data-skip triggered by advancing to
  // the next header without consuming data. Both route the fuzzed input into
  // the rar5 filter machinery along distinct stacks.
  while ((hdr_ret = archive_read_next_header(a, &entry)) == ARCHIVE_OK) {
    if (++header_count > 4096)
      break;

    // Per-header mode selection, cheaply derived from the header counter so
    // the fuzzer can explore both modes by shaping how many entries exist.
    int mode = header_count & 1;

    if (mode == 0) {
      // Mode A: block-wise read. This drives rar5_read_data -> do_unpack and
      // validates the public (buff,size,offset) contract that no sanitizer
      // checks on its own.
      const void *block = nullptr;
      size_t block_size = 0;
      la_int64_t block_off = 0;
      la_int64_t prev_end = -1;
      int guard = 0;
      int r;
      while ((r = archive_read_data_block(a, &block, &block_size,
                                          &block_off)) == ARCHIVE_OK) {
        if (++guard > 100000)
          break;

        // Oracle: a correct unpacker never reports a block that begins before
        // the end of the previously returned block (data must not overlap
        // backwards in the output stream) — this is the output-space analogue
        // of the filter block_start/block_length bookkeeping whose corruption
        // produced the overflow. If the internal offset/length accounting is
        // wrong (the very class of bug behind the circular_memcpy overflow)
        // this relation can be violated without any memory-safety trap.
        if (block_off < 0) {
          fprintf(stderr,
                  "[oracle:neg_offset] archive_read_data_block returned "
                  "negative offset %lld\n",
                  (long long)block_off);
          std::abort();
        }
        if (prev_end >= 0 && block_off < prev_end) {
          fprintf(stderr,
                  "[oracle:overlap] block offset %lld < previous end %lld "
                  "(non-monotonic output region)\n",
                  (long long)block_off, (long long)prev_end);
          std::abort();
        }

        // Force ASan to validate that size bytes are actually readable from
        // the returned pointer. If run_e8e9_filter / circular_memcpy produced
        // a filtered_buf shorter than the advertised block_length, this read
        // will trip at a different innermost frame than the internal memcpy.
        if (block && block_size) {
          volatile uint64_t s = touch(block, block_size);
          (void)s;
        }

        // Next block must start at or after this block's end.
        la_int64_t this_end = block_off + (la_int64_t)block_size;
        if (this_end < block_off) {
          fprintf(stderr,
                  "[oracle:size_overflow] block_off %lld + size %zu "
                  "overflows\n",
                  (long long)block_off, block_size);
          std::abort();
        }
        prev_end = this_end;
      }
      // r == ARCHIVE_EOF/WARN/FATAL ends the loop; FATAL stops iteration.
      if (r == ARCHIVE_FATAL)
        break;
    } else {
      // Mode B: do not consume the data at all. Advancing to the next header
      // forces _archive_read_next_header2 -> archive_read_data_skip ->
      // rar5_read_data_skip, which for solid archives re-extracts the stream
      // (the exact crash-report path #7). This re-enters the filter code with
      // skip_mode set, a different state than the data-read path, exercising
      // whether the filter range assumption holds when checksum verification
      // is bypassed.
      //
      // We intentionally issue a single bounded read first so skip has to
      // reconcile partial consumption, then fall through to the loop's next
      // archive_read_next_header which performs the skip.
      uint8_t small[64];
      la_ssize_t r = archive_read_data(a, small, sizeof(small));
      if (r == ARCHIVE_FATAL)
        break;
      (void)r;
    }
  }

  archive_read_free(a);
  return 0;
}