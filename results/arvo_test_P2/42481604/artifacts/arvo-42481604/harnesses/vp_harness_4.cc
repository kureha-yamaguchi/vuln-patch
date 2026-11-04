#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <unistd.h>
#include <vector>

#include "archive.h"
#include "archive_entry.h"

namespace {

struct Buffer {
  const uint8_t *buf;
  size_t len;
  size_t pos;
};

// Streaming reader: hand out the data in small chunks so that the
// multi-volume / merge-block logic in process_block / merge_block is
// exercised with partial reads rather than a single flat buffer.
ssize_t reader_callback(struct archive *a, void *client_data,
                        const void **block) {
  (void)a;
  Buffer *b = reinterpret_cast<Buffer *>(client_data);
  if (b->pos >= b->len) {
    *block = nullptr;
    return 0;
  }
  size_t remaining = b->len - b->pos;
  // Chunk it: forces read_ahead/consume to span callback boundaries.
  size_t chunk = remaining > 37 ? 37 : remaining;
  *block = b->buf + b->pos;
  b->pos += chunk;
  return static_cast<ssize_t>(chunk);
}

int skip_callback(struct archive *a, void *client_data, int64_t request) {
  (void)a;
  Buffer *b = reinterpret_cast<Buffer *>(client_data);
  if (request < 0) return 0;
  size_t remaining = b->len - b->pos;
  int64_t advance = request;
  if (static_cast<uint64_t>(advance) > remaining)
    advance = static_cast<int64_t>(remaining);
  b->pos += static_cast<size_t>(advance);
  return static_cast<int>(advance);
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size == 0)
    return 0;

  struct archive *a = archive_read_new();
  if (a == nullptr)
    return 0;

  // Route specifically into the rar5 reader so the touched region
  // (process_base_block / skip_unprocessed_bytes / rar5_read_data_skip)
  // is the one that handles this input.
  archive_read_support_filter_all(a);
  archive_read_support_format_rar5(a);
  archive_read_support_format_all(a);

  Buffer buffer = {data, size, 0};

  // Use archive_read_open2 with a skip callback. This exercises the
  // skip-driven consumption path (rar5_read_data_skip ->
  // skip_unprocessed_bytes, the function the fix lives in), which the
  // generic reference harness never drives because it supplies the
  // whole buffer at once with no skip callback.
  if (archive_read_open2(a, &buffer, /*open=*/nullptr, reader_callback,
                         skip_callback, /*close=*/nullptr) != ARCHIVE_OK) {
    archive_read_free(a);
    return 0;
  }

  std::vector<uint8_t> data_buffer(getpagesize(), 0);
  struct archive_entry *entry = nullptr;

  int header_count = 0;
  while (header_count++ < 4096) {
    int ret = archive_read_next_header(a, &entry);
    if (ret == ARCHIVE_EOF || ret == ARCHIVE_FATAL)
      break;
    if (ret == ARCHIVE_RETRY)
      continue;

    // Alternate between two divergent paths into the block-parsing
    // region, selected by entry size parity:
    //
    //  - skip path: archive_read_data_skip -> rar5_read_data_skip ->
    //    skip_unprocessed_bytes (the TOUCHED function) which in merge
    //    mode calls consume() on bytes_remaining, driving the same
    //    block-size accounting the fix guards.
    //
    //  - data path: archive_read_data -> rar5_read_data ->
    //    do_uncompress_file -> ... -> decode_number -> read_bits_16
    //    (the original crash chain), reached here after possibly having
    //    skipped prior entries, i.e. a different accumulated state.
    int64_t esize = archive_entry_size(entry);

    if ((esize & 1) == 0) {
      // Skip route into the touched function.
      int sret = archive_read_data_skip(a);

      // Oracle: after a successful skip of a non-directory entry, a
      // subsequent data read on the same (now-consumed) entry must not
      // return positive bytes -- the entry's data stream is exhausted.
      if (sret == ARCHIVE_OK) {
        ssize_t r2 = archive_read_data(a, data_buffer.data(),
                                       data_buffer.size());
        if (r2 > 0) {
          fprintf(stderr,
                  "[oracle:skip-then-read] read returned %zd bytes after a "
                  "successful data_skip of the same entry\n",
                  r2);
          std::abort();
        }
      } else if (sret == ARCHIVE_FATAL) {
        break;
      }
    } else {
      // Decompression route (the original crash chain), but arrived at
      // via a possibly skip-advanced state from prior iterations.
      ssize_t r;
      size_t total = 0;
      while ((r = archive_read_data(a, data_buffer.data(),
                                    data_buffer.size())) > 0) {
        total += static_cast<size_t>(r);
        // Oracle: if entry declared a non-negative size, the amount of
        // decompressed data produced must not exceed it. The unpacker
        // itself already errors on "written too many bytes", but that
        // check compares write pointers, not what the API actually
        // handed us; cross-check the API-visible byte total.
        if (esize >= 0 &&
            total > static_cast<size_t>(esize) + data_buffer.size()) {
          fprintf(stderr,
                  "[oracle:oversize-output] produced %zu bytes for entry of "
                  "declared size %lld\n",
                  total, static_cast<long long>(esize));
          std::abort();
        }
      }
      if (r == ARCHIVE_FATAL)
        break;
    }
  }

  archive_read_free(a);
  return 0;
}