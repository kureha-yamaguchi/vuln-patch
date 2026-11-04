#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <unistd.h>
#include <vector>

#include "archive.h"
#include "archive_entry.h"

// Sibling-bug harness for the rar5 circular_memcpy / run_e8e9_filter
// heap-buffer-overflow root cause.
//
// ROOT CAUSE (from the crash report):
//   run_filter() allocates rar->cstate.filtered_buf with
//   malloc(flt->block_length), but run_e8e9_filter() then performs a
//   circular_memcpy() over the window using
//     [solid_offset + block_start, solid_offset + block_start + block_length)
//   and READS from window_buf indexed by window_mask. The filter block's
//   geometry (block_start / block_length) is attacker controlled and is NOT
//   validated against the actual amount of window data that has been produced.
//   The faulting access is a READ of the window buffer during the copy.
//
// The already-covered path reaches this via:
//   rar5_read_data_skip -> rar5_read_data -> ... -> apply_filters.
//
// To add NEW evidence we drive the SAME input shape through a DIFFERENT
// entry/call sequence of the touched region:
//   * We let the reader-callback hand bytes to libarchive in SMALL,
//     streamed chunks rather than one big block. This changes read_ahead /
//     __archive_read_ahead buffering behaviour and the order in which the
//     uncompressor is fed, so the stack and buffering state entering
//     circular_memcpy differ from the one-shot reader of the reference
//     harness.
//   * We call archive_read_data_block() (a distinct public API than the
//     archive_read_data() used by the reference harness) which routes through
//     use_data()/do_unpack()->uncompress_file along a different call order.
//   * We additionally invoke archive_read_data_skip() to exercise the solid
//     "extract-and-dispose" skip route (rar5_read_data_skip in solid mode),
//     another distinct entry into do_uncompress_file / apply_filters.
//
// We also add a metamorphic / invariant ORACLE that no sanitizer performs:
// across repeated archive_read_data_block() calls the reported offset must be
// monotonically non-decreasing and the cumulative decompressed size must never
// exceed the entry's declared size. A fix that only clamps the memcpy but
// leaves the filter geometry lying about produced data would still violate
// these relations.

namespace {

struct Buffer {
  const uint8_t *buf;
  size_t len;
  size_t pos;
  size_t chunk;
};

ssize_t reader_callback(struct archive *a, void *client_data,
                        const void **block) {
  (void)a;
  Buffer *b = reinterpret_cast<Buffer *>(client_data);
  if (b->pos >= b->len) {
    *block = nullptr;
    return 0;
  }
  size_t remaining = b->len - b->pos;
  size_t give = b->chunk ? b->chunk : remaining;
  if (give > remaining) give = remaining;
  *block = b->buf + b->pos;
  b->pos += give;
  return (ssize_t)give;
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Carve a small control byte for the streaming chunk size, but keep the
  // main payload mapping identical to the reference harness: the whole input
  // is handed to libarchive as archive data (no length prefix, no re-encode).
  // The PoC seed therefore still flows in unchanged.
  if (size == 0)
    return 0;

  // Derive chunk size from the input so mutations can vary buffering, but
  // default to a small chunk to force multi-call streaming on the seed.
  size_t chunk = 0;
  {
    // Use a byte near the end so we don't disturb the magic/header prefix the
    // parser depends on.
    uint8_t c = data[size - 1];
    static const size_t choices[] = {7, 13, 16, 32, 64, 0 /*=all*/};
    chunk = choices[c % (sizeof(choices) / sizeof(choices[0]))];
  }

  struct archive *a = archive_read_new();
  if (!a)
    return 0;

  archive_read_support_filter_all(a);
  archive_read_support_format_all(a);

  Buffer buffer = {data, size, 0, chunk};
  if (archive_read_open(a, &buffer, nullptr, reader_callback, nullptr) !=
      ARCHIVE_OK) {
    archive_read_free(a);
    return 0;
  }

  struct archive_entry *entry = nullptr;
  int header_count = 0;

  while (archive_read_next_header(a, &entry) == ARCHIVE_OK) {
    if (++header_count > 64)
      break;

    la_int64_t declared_size = -1;
    if (archive_entry_size_is_set(entry))
      declared_size = archive_entry_size(entry);

    // Drive the decompressor via archive_read_data_block() — a different
    // public entry than the reference harness's archive_read_data(). This
    // routes use_data()/do_unpack()->uncompress_file->apply_filters along a
    // distinct call order, so reaching circular_memcpy here produces a stack
    // that differs from the already-covered one.
    const void *blk = nullptr;
    size_t blk_sz = 0;
    la_int64_t blk_off = 0;

    la_int64_t prev_off = -1;
    long long cumulative = 0;
    int iters = 0;
    int r;

    while ((r = archive_read_data_block(a, &blk, &blk_sz, &blk_off)) ==
           ARCHIVE_OK) {
      if (++iters > 4096)
        break;

      // ---- ORACLE 1: offsets returned to the application must be
      // monotonically non-decreasing. A filter whose block_start/length lie
      // about produced data can make the unpacker emit overlapping or
      // rewound offsets that no sanitizer flags.
      if (prev_off >= 0 && blk_off < prev_off) {
        fprintf(stderr,
                "[oracle:rar5-offset-monotonic] data_block offset went "
                "backwards: prev=%lld now=%lld\n",
                (long long)prev_off, (long long)blk_off);
        std::abort();
      }
      prev_off = blk_off;

      cumulative += (long long)blk_sz;

      // ---- ORACLE 2: total decompressed bytes must not exceed the declared
      // entry size (rar5_read_data itself guards last_write_ptr vs
      // unpacked_size for non-skip mode; a mismatch here means the produced
      // data and the declared geometry disagree).
      if (declared_size >= 0 && cumulative > (long long)declared_size) {
        fprintf(stderr,
                "[oracle:rar5-size-overrun] decompressed %lld bytes exceeds "
                "declared size %lld\n",
                cumulative, (long long)declared_size);
        std::abort();
      }
    }

    if (r == ARCHIVE_FATAL)
      break;

    // Also exercise the skip route (rar5_read_data_skip). In solid archives
    // this extracts-and-disposes remaining blocks, which is yet another
    // distinct entry into do_uncompress_file / apply_filters -> run_filter.
    int sr = archive_read_data_skip(a);
    if (sr == ARCHIVE_FATAL)
      break;
  }

  archive_read_free(a);
  return 0;
}