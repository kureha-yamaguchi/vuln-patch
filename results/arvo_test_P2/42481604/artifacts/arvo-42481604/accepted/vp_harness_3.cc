#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

#include "archive.h"
#include "archive_entry.h"

namespace {

struct Buffer {
  const uint8_t *buf;
  size_t len;
  size_t off;
};

// A reader that can serve data incrementally in chunks, so that
// read_ahead / __archive_read_ahead stitching and the merge/skip
// paths see a more realistic, fragmented stream than a one-shot blob.
ssize_t reader_callback(struct archive *a, void *client_data,
                        const void **block) {
  (void)a;
  Buffer *buffer = reinterpret_cast<Buffer *>(client_data);
  if (buffer->off >= buffer->len) {
    *block = nullptr;
    return 0;
  }
  size_t remaining = buffer->len - buffer->off;
  // Serve in bounded chunks to force the parser through its
  // re-entrant block-merging / prefetch code paths.
  size_t chunk = remaining;
  if (chunk > 64)
    chunk = 64;
  *block = buffer->buf + buffer->off;
  buffer->off += chunk;
  return (ssize_t)chunk;
}

int64_t skip_callback(struct archive *a, void *client_data, int64_t request) {
  (void)a;
  Buffer *buffer = reinterpret_cast<Buffer *>(client_data);
  if (request < 0)
    return 0;
  size_t remaining = buffer->len - buffer->off;
  if ((uint64_t)request > remaining)
    request = (int64_t)remaining;
  buffer->off += (size_t)request;
  return request;
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size == 0)
    return 0;

  struct archive *a = archive_read_new();
  if (a == nullptr)
    return 0;

  // Register only the RAR5 format to keep the fuzzer focused on the
  // touched region, but still enable all filters so prefixed/compressed
  // containers are handled.
  archive_read_support_filter_all(a);
  archive_read_support_format_rar5(a);

  Buffer buffer = {data, size, 0};

  // NOTE: new route. The reference harness used archive_read_open with only
  // a read callback. Here we register a skip callback too, which steers the
  // reader through __archive_read_consume / the seek-skip machinery that
  // rar5_read_data_skip -> skip_unprocessed_bytes relies on. The chunked
  // reader also forces merge_block / read_ahead stitching.
  if (archive_read_open2(a, &buffer, /*open=*/nullptr, reader_callback,
                         skip_callback, /*close=*/nullptr) != ARCHIVE_OK) {
    archive_read_free(a);
    return 0;
  }

  struct archive_entry *entry = nullptr;

  // Drive headers, and for each entry use archive_read_data_block (the
  // sibling public entry point feeding rar5_read_data -> do_unpack ->
  // uncompress_file -> process_block -> do_uncompress_block -> decode_number
  // -> read_bits_16) instead of archive_read_data. This exercises the exact
  // crash call-chain through a route no accepted harness takes.
  int header_iters = 0;
  while (header_iters++ < 64) {
    int r = archive_read_next_header(a, &entry);
    if (r == ARCHIVE_EOF || r == ARCHIVE_FATAL)
      break;
    if (r == ARCHIVE_RETRY)
      continue;

    // Probe entry metadata to drive process_base_block derived state.
    (void)archive_entry_pathname(entry);
    (void)archive_entry_size(entry);

    // Pull all data blocks for this entry via the block interface, which
    // internally loops rar5_read_data and, on the next header, triggers
    // rar5_read_data_skip -> skip_unprocessed_bytes (the touched function).
    const void *block = nullptr;
    size_t block_size = 0;
    int64_t block_offset = 0;
    int data_iters = 0;
    while (data_iters++ < 4096) {
      int dr = archive_read_data_block(a, &block, &block_size, &block_offset);
      if (dr == ARCHIVE_EOF)
        break;
      if (dr == ARCHIVE_FATAL)
        break;
      if (dr == ARCHIVE_RETRY)
        continue;
      if (block_size == 0)
        break;

      // Oracle: a successful data block must present an in-bounds,
      // non-null buffer with a sane offset. Any correct implementation
      // that returns ARCHIVE_OK must hand back readable memory; a negative
      // offset or null buffer with nonzero size signals state corruption
      // in the uncompress bookkeeping (the same bookkeeping the fix touches).
      if (dr == ARCHIVE_OK) {
        if (block == nullptr && block_size != 0) {
          fprintf(stderr,
                  "[oracle:rar5-null-block] non-empty block with null ptr\n");
          std::abort();
        }
        if (block_offset < 0) {
          fprintf(stderr,
                  "[oracle:rar5-neg-offset] negative data block offset %lld\n",
                  (long long)block_offset);
          std::abort();
        }
        // Force an actual read of the first and last byte to make the
        // sanitizer witness any heap-buffer-overflow in the returned span.
        if (block != nullptr && block_size > 0) {
          const volatile uint8_t *p =
              reinterpret_cast<const volatile uint8_t *>(block);
          volatile uint8_t sink = p[0];
          sink ^= p[block_size - 1];
          (void)sink;
        }
      }
    }
  }

  archive_read_free(a);
  return 0;
}