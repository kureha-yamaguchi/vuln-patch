#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

#include "archive.h"
#include "archive_entry.h"

// Sibling-bug harness for the RAR5 e8e9/circular_memcpy region.
//
// The original crash is a heap-buffer-overflow in circular_memcpy, reached from
// run_e8e9_filter via run_filter -> apply_filters -> do_uncompress_file ->
// uncompress_file -> do_unpack -> rar5_read_data -> rar5_read_data_skip ->
// process_base_block -> rar5_read_header -> _archive_read_next_header.
//
// The canonical (already-found) path reaches the filter via rar5_read_data_skip
// being invoked from process_base_block (i.e. while reading the NEXT header the
// library implicitly skips/extracts the previous solid file's data).
//
// This harness instead routes the SAME input shape through a DIFFERENT entry
// point / call sequence into the region:
//
//   * It drives the unpack path through archive_read_data() /
//     archive_read_data_block() EXPLICITLY (the use_data/do_unpack ->
//     uncompress_file path), rather than relying solely on the implicit
//     data-skip performed when fetching the next header. This makes the stack
//     to circular_memcpy differ (filter applied during an explicit
//     rar5_read_data call driven by the client rather than during the implicit
//     skip triggered by process_base_block).
//
//   * It also adds a metamorphic oracle around the client-visible decoded
//     stream: for a given archive, the total number of bytes delivered by the
//     streaming archive_read_data() loop must equal the number delivered by the
//     block-wise archive_read_data_block() loop on a freshly reopened copy of
//     the same bytes. Any correct implementation must agree on how much data an
//     entry produces regardless of which read primitive the client uses.
//     A disagreement (that is NOT merely one side hitting a fatal/premature
//     error the other didn't) signals state-dependent decode divergence in the
//     filter/window machinery that no sanitizer would flag.
//
// The reader callback hands the whole buffer once, exactly like the reference
// harness, so the recorded PoC maps to the API identically and remains a valid
// seed.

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

struct archive *open_rar5(Buffer *buffer) {
  struct archive *a = archive_read_new();
  if (!a) return nullptr;
  // Keep the format surface broad like the reference harness so the PoC's
  // generic bytes still reach the rar5 reader, but focus on rar5.
  archive_read_support_filter_all(a);
  archive_read_support_format_all(a);
  if (archive_read_open(a, buffer, nullptr, reader_callback, nullptr) !=
      ARCHIVE_OK) {
    archive_read_free(a);
    return nullptr;
  }
  return a;
}

// Walk all entries, draining each via archive_read_data() (streaming API).
// Returns total bytes delivered across all entries; sets *fatal if a fatal
// condition was observed.
long long drain_streaming(const uint8_t *data, size_t size, bool *fatal) {
  *fatal = false;
  Buffer buffer = {data, size};
  struct archive *a = open_rar5(&buffer);
  if (!a) {
    *fatal = true;
    return -1;
  }

  long long total = 0;
  std::vector<uint8_t> tmp(65536, 0);
  struct archive_entry *entry = nullptr;
  int entries = 0;
  int hr;
  while ((hr = archive_read_next_header(a, &entry)) == ARCHIVE_OK) {
    if (++entries > 4096) break;
    ssize_t r;
    long long guard = 0;
    while ((r = archive_read_data(a, tmp.data(), tmp.size())) > 0) {
      total += (long long)r;
      if (++guard > (1 << 20)) break;  // avoid pathological loops
    }
    if (r == ARCHIVE_FATAL) {
      *fatal = true;
      break;
    }
  }
  if (hr == ARCHIVE_FATAL) *fatal = true;

  archive_read_free(a);
  return total;
}

// Walk all entries, draining each via archive_read_data_block() (block API).
// This exercises the do_unpack / use_data path through a different public
// primitive, producing a different call stack into the filter region.
long long drain_blockwise(const uint8_t *data, size_t size, bool *fatal) {
  *fatal = false;
  Buffer buffer = {data, size};
  struct archive *a = open_rar5(&buffer);
  if (!a) {
    *fatal = true;
    return -1;
  }

  long long total = 0;
  struct archive_entry *entry = nullptr;
  int entries = 0;
  int hr;
  while ((hr = archive_read_next_header(a, &entry)) == ARCHIVE_OK) {
    if (++entries > 4096) break;
    const void *block = nullptr;
    size_t blen = 0;
    la_int64_t boff = 0;
    int r;
    long long guard = 0;
    while ((r = archive_read_data_block(a, &block, &blen, &boff)) ==
           ARCHIVE_OK) {
      total += (long long)blen;
      if (++guard > (1 << 20)) break;
    }
    if (r == ARCHIVE_FATAL) {
      *fatal = true;
      break;
    }
    // ARCHIVE_EOF for this entry => move to next header.
  }
  if (hr == ARCHIVE_FATAL) *fatal = true;

  archive_read_free(a);
  return total;
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size == 0) return 0;

  // Path A: explicit block-wise extraction. This drives the window/filter
  // machinery through archive_read_data_block()'s do_unpack path rather than
  // the implicit data-skip triggered while reading the next header.
  bool fatal_block = false;
  long long total_block = drain_blockwise(data, size, &fatal_block);

  // Path B: streaming extraction over a fresh archive on the SAME bytes.
  bool fatal_stream = false;
  long long total_stream = drain_streaming(data, size, &fatal_stream);

  // Metamorphic oracle: two client-side read primitives applied to the same
  // archive bytes must deliver the same number of bytes for a correct
  // implementation. Only flag when both runs completed without a fatal error
  // (otherwise one side legitimately aborted early and totals may differ for
  // benign reasons). A divergence here indicates read-primitive-dependent
  // decoding — a state-machine defect in the same region that houses the
  // filter/window bug, invisible to sanitizers.
  if (!fatal_block && !fatal_stream &&
      total_block >= 0 && total_stream >= 0 &&
      total_block != total_stream) {
    fprintf(stderr,
            "[oracle:rar5_read_primitive_divergence] "
            "block=%lld stream=%lld bytes disagree for identical input\n",
            total_block, total_stream);
    std::abort();
  }

  return 0;
}