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
// ROOT CAUSE (from the crash report): run_filter() sizes filtered_buf with
// malloc(flt->block_length), but run_e8e9_filter()/circular_memcpy() then read
// from window_buf over the range
//   [solid_offset + block_start, solid_offset + block_start + block_length)
// masked by window_mask.  The attacker controls block_start / block_length /
// window_mask (the window allocated in init_unpack) independently of the
// actual decoded window size, so the memcpy source range can exceed the
// allocation.  The assumption those frames make is:
//     "the window_buf allocation fully covers every byte in the filter's
//      masked source range."
// A sibling is ANY way of violating that assumption, including along paths
// that reach apply_filters through a DIFFERENT entry sequence than the PoC.
//
// WHAT THIS HARNESS DOES DIFFERENTLY:
//  * It keeps the PoC bytes-to-API mapping (feed (data,size) straight into a
//    single-shot reader callback, exactly like the reference harness) so the
//    seeded PoC stays valid.
//  * But instead of the reference harness's "next_header then read_data" loop,
//    it drives the SAME parsed state through a different call ORDER and through
//    additional sibling entry points of the region:
//      - it uses archive_read_data_skip() (-> rar5_read_data_skip ->
//        rar5_read_data -> uncompress_file -> apply_filters) interleaved with
//        header reads, so the filter machinery is reached via the skip path in
//        solid archives rather than the plain read-data path.
//      - it uses archive_read_data_block() as an alternative data pump.
//    These produce a different stack into apply_filters/run_filter than the
//    already-covered rar5_read_data path.
//  * It adds a metamorphic / invariant oracle around archive_read_data:
//    the reported offset + returned size for consecutive blocks of one entry
//    must be monotonically non-decreasing and must never exceed the entry's
//    declared size.  A fix that merely clamps the memcpy but still lets the
//    unpacker emit bytes past unpacked_size would be caught here where no
//    sanitizer fires.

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
  // Use the low bit of the first byte to pick between two data-pump strategies,
  // but ALWAYS pass the full (data,size) as the archive body unchanged so the
  // recorded PoC remains a valid seed. We do NOT strip or reinterpret bytes.
  int mode = (size > 0) ? (data[0] & 1) : 0;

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

  while (archive_read_next_header(a, &entry) == ARCHIVE_OK) {
    int64_t declared_size = 0;
    int have_declared = 0;
    if (archive_entry_size_is_set(entry)) {
      declared_size = archive_entry_size(entry);
      have_declared = 1;
    }

    if (mode == 0) {
      // SIBLING PATH A: pump the entry via archive_read_data_block(), which
      // reaches use_data/do_unpack -> uncompress_file -> apply_filters with a
      // different innermost caller than the plain archive_read_data() loop.
      const void *buff = nullptr;
      size_t blk = 0;
      int64_t off = 0;
      int64_t prev_end = 0;
      int first = 1;
      int r;
      while ((r = archive_read_data_block(a, &buff, &blk, &off)) == ARCHIVE_OK) {
        // ORACLE: within one entry the produced byte ranges must not go
        // backwards and must not exceed the declared uncompressed size.
        int64_t end = off + (int64_t)blk;
        if (!first) {
          if (off < prev_end) {
            fprintf(stderr,
                    "[oracle:rar5_block_offset_regress] block offset %lld < "
                    "previous end %lld\n",
                    (long long)off, (long long)prev_end);
            std::abort();
          }
        }
        if (have_declared && declared_size >= 0 && end > declared_size) {
          fprintf(stderr,
                  "[oracle:rar5_block_past_size] block end %lld exceeds "
                  "declared entry size %lld\n",
                  (long long)end, (long long)declared_size);
          std::abort();
        }
        prev_end = end;
        first = 0;
        if (blk == 0)
          break;
      }
      if (r == ARCHIVE_FATAL)
        break;
    } else {
      // SIBLING PATH B: deliberately SKIP the data for each entry. In solid
      // RAR5 archives rar5_read_data_skip() must actually unpack (to rebuild
      // window state) and therefore reaches apply_filters()/run_filter()
      // through the skip path -- a different stack than the PoC's read path.
      // We also do a short partial read first, then a skip, to exercise the
      // re-entrant / mixed read-then-skip sequence.
      std::vector<uint8_t> tmp(4096, 0);
      ssize_t rd = archive_read_data(a, tmp.data(), tmp.size());
      if (rd == ARCHIVE_FATAL)
        break;
      if (have_declared && declared_size >= 0 && rd > 0 && rd > declared_size) {
        fprintf(stderr,
                "[oracle:rar5_read_past_size] single read %lld exceeds "
                "declared entry size %lld\n",
                (long long)rd, (long long)declared_size);
        std::abort();
      }
      int sr = archive_read_data_skip(a);
      if (sr == ARCHIVE_FATAL)
        break;
    }
  }

  archive_read_free(a);
  return 0;
}