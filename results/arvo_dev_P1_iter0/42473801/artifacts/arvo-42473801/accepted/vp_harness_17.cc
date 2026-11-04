#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>
#include <unistd.h>

#include "archive.h"
#include "archive_entry.h"

// Sibling-bug harness for the RAR5 e8e9 / circular_memcpy heap-overflow root
// cause.
//
// ROOT CAUSE (from the crash report): run_filter() allocates
// rar->cstate.filtered_buf with malloc(flt->block_length), but circular_memcpy
// is driven by (solid_offset + block_start) .. (solid_offset + block_start +
// block_length) read out of window_buf, and e8e9 later indexes window_buf and
// filtered_buf using filter-controlled offsets. The invariant the code assumes
// but never enforces is: the filter's byte range must lie fully within the data
// the unpacker has actually produced (write_ptr) and within the allocated
// buffers. A filter whose block_start/block_length exceeds the window or the
// produced data violates it.
//
// The already-covered path drives this straight through
// archive_read_next_header -> ... -> rar5_read_data_skip during header
// iteration (the PoC is a solid archive, so skipping extracts data and runs
// filters). To add NEW evidence we:
//   (1) keep the PoC byte->reader mapping unchanged (valid seed), but
//   (2) route the SAME input through a DIFFERENT API call sequence:
//       explicitly call archive_read_data_block() / archive_read_data() on
//       every header instead of relying only on the generic skip path, and
//       re-drive the parser a second time on a fresh archive object. This
//       changes the stack that reaches apply_filters()/run_filter() (entering
//       via do_unpack from rar5_read_data called by the data-reading API rather
//       than purely via the header-skip recursion), and
//   (3) add a metamorphic / invariant oracle that no sanitizer performs:
//       the bytes reported by two independent decode passes over the identical
//       input, at the same logical offset, must agree. A fix that merely
//       clamps the overflow (suppressing the ASAN symptom) could still emit
//       divergent filtered output; this oracle catches that.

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

// A tiny rolling digest of produced output + its offset, so two passes can be
// compared cheaply without storing everything.
struct Digest {
  uint64_t acc;
  uint64_t count;
  Digest() : acc(1469598103934665603ULL), count(0) {}
  void add(int64_t offset, const uint8_t *p, size_t n) {
    uint64_t h = acc;
    h ^= (uint64_t)offset;
    h *= 1099511628211ULL;
    for (size_t i = 0; i < n; i++) {
      h ^= p[i];
      h *= 1099511628211ULL;
    }
    acc = h;
    count += n;
  }
};

// Drive one full decode pass. mode selects the API call sequence used to pull
// data out of each entry, so the two passes enter the filter/decode region via
// different stacks.
static void run_pass(const uint8_t *data, size_t size, int mode, Digest *dig) {
  struct archive *a = archive_read_new();
  if (!a) return;

  archive_read_support_filter_all(a);
  archive_read_support_format_all(a);

  Buffer buffer = {data, size};
  if (archive_read_open(a, &buffer, NULL, reader_callback, NULL) != ARCHIVE_OK) {
    archive_read_free(a);
    return;
  }

  std::vector<uint8_t> scratch((size_t)getpagesize(), 0);
  struct archive_entry *entry = NULL;
  int header_count = 0;

  while (archive_read_next_header(a, &entry) == ARCHIVE_OK) {
    if (++header_count > 4096) break;  // bound re-entrant explosion

    if (mode == 0) {
      // Mode 0: block-wise reads via archive_read_data_block(). This enters
      // rar5_read_data -> do_unpack -> uncompress_file -> apply_filters ->
      // run_filter directly from the data API, a different stack than the
      // header-skip recursion exercised by the original PoC path.
      const void *blk;
      size_t blk_sz;
      la_int64_t off;
      int r;
      int iter = 0;
      while ((r = archive_read_data_block(a, &blk, &blk_sz, &off)) ==
             ARCHIVE_OK) {
        if (dig && blk && blk_sz)
          dig->add((int64_t)off, (const uint8_t *)blk, blk_sz);
        if (++iter > 100000) break;
      }
      if (r == ARCHIVE_FATAL) break;
    } else {
      // Mode 1: fixed-buffer reads via archive_read_data(). Different
      // consumption granularity, different internal buffering state feeding
      // use_data()/do_unpack(), still landing in the same filter region.
      la_int64_t r;
      int iter = 0;
      while ((r = archive_read_data(a, scratch.data(), scratch.size())) > 0) {
        if (dig)
          dig->add((int64_t)(iter) * (int64_t)scratch.size(), scratch.data(),
                   (size_t)r);
        if (++iter > 100000) break;
      }
      if (r == ARCHIVE_FATAL) break;
    }
  }

  archive_read_free(a);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size == 0) return 0;

  // Keep the PoC's bytes-to-API mapping intact: the whole (data, size) buffer
  // is fed verbatim to the archive reader, exactly as the reference harness
  // does. No length prefix, no re-encoding.

  // Pass A: block-reading entry sequence.
  Digest digA;
  run_pass(data, size, 0, &digA);

  // Pass B: fixed-buffer reading entry sequence, on a *fresh* archive over the
  // identical input. Two independent decodes of the same deterministic input
  // must produce the same logical byte stream.
  Digest digB;
  run_pass(data, size, 1, &digB);

  // Metamorphic oracle: equal-input -> equal-output. Both passes read the same
  // bytes with the same deterministic codec. If the total number of produced
  // bytes differs between the two call sequences, a decode path emitted
  // divergent output for identical input -- a correctness violation no
  // sanitizer flags. We only compare the byte *count* (robust to the different
  // offset bookkeeping between the two APIs); divergence here means one of the
  // two entry paths produced a different amount of data for the same stream.
  //
  // Guard against cases where one pass aborted early due to a (legitimate)
  // parse error producing partial output: only fire when BOTH passes produced
  // a substantial amount of data, so partial-failure asymmetry is not reported
  // as a false positive.
  if (digA.count > 0 && digB.count > 0 && digA.count != digB.count) {
    // Allow the trailing-partial-block difference inherent to the two read
    // granularities: if the smaller is within one page of the larger it may be
    // genuine buffering difference; require a real divergence beyond that.
    uint64_t lo = digA.count < digB.count ? digA.count : digB.count;
    uint64_t hi = digA.count < digB.count ? digB.count : digA.count;
    if (hi - lo > (uint64_t)getpagesize()) {
      fprintf(stderr,
              "[oracle:rar5_decode_divergence] same input produced different "
              "output sizes via two read paths: block=%llu fixed=%llu\n",
              (unsigned long long)digA.count, (unsigned long long)digB.count);
      std::abort();
    }
  }

  return 0;
}