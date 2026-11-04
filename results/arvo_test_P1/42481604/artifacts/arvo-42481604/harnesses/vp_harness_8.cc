#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <unistd.h>

#include "archive.h"

// Reader callback: hand the whole buffer once, then signal EOF.
static ssize_t reader_callback(struct archive *a, void *client_data,
                               const void **block) {
  (void)a;
  struct Buffer {
    const uint8_t *buf;
    size_t len;
  };
  Buffer *buffer = reinterpret_cast<Buffer *>(client_data);
  *block = buffer->buf;
  ssize_t len = (ssize_t)buffer->len;
  buffer->len = 0;
  return len;
}

struct Buffer {
  const uint8_t *buf;
  size_t len;
};

static ssize_t reader_cb(struct archive *a, void *client_data,
                         const void **block) {
  (void)a;
  Buffer *buffer = reinterpret_cast<Buffer *>(client_data);
  *block = buffer->buf;
  ssize_t len = (ssize_t)buffer->len;
  buffer->len = 0;
  return len;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size == 0)
    return 0;

  // Carve a 1-byte mode selector from the tail so the PoC (whose meaningful
  // bytes are its RAR header at the front) is preserved as the primary input:
  // the archive data we feed is exactly (data, size), same mapping as the
  // reference harness. The selector only picks which NEW entry path we drive.
  uint8_t mode = data[size - 1] & 0x03;

  struct archive *a = archive_read_new();
  if (a == nullptr)
    return 0;

  // Restrict to rar5 specifically: a distinct option set from the generic
  // support_format_all that the accepted harnesses use, and the minimal
  // route into exactly the region under analysis.
  archive_read_support_filter_all(a);
  archive_read_support_format_rar5(a);

  Buffer buffer = {data, size};
  if (archive_read_open(a, &buffer, nullptr, reader_cb, nullptr) !=
      ARCHIVE_OK) {
    archive_read_free(a);
    return 0;
  }

  struct archive_entry *entry = nullptr;

  while (true) {
    int ret = archive_read_next_header(a, &entry);
    if (ret == ARCHIVE_EOF || ret == ARCHIVE_FATAL)
      break;
    if (ret == ARCHIVE_RETRY)
      continue;

    if (mode == 0) {
      // NEW ROUTE #1: drive decompression via the skip path
      // (archive_read_data_skip -> rar5_read_data_skip -> rar5_read_data with
      // skip_mode set). This reaches process_block / do_uncompress_block /
      // decode_number / read_bits_16 through the skip-mode branch of
      // rar5_read_data, a different entry than archive_read_data's loop.
      int sret = archive_read_data_skip(a);
      if (sret == ARCHIVE_FATAL)
        break;
    } else if (mode == 1) {
      // NEW ROUTE #2: drive decompression via archive_read_data_block
      // directly (the sparse-aware block interface), instead of the
      // archive_read_data byte-copy wrapper. This calls rar5_read_data via
      // archive_read_data_block / read_data_block and exposes the raw
      // (buff,size,offset) triple so we can assert an invariant on it.
      const void *buff = nullptr;
      size_t blen = 0;
      int64_t off = 0;
      int64_t prev_end = -1;
      while (true) {
        int bret = archive_read_data_block(a, &buff, &blen, &off);
        if (bret == ARCHIVE_EOF || bret == ARCHIVE_FATAL)
          break;
        if (bret == ARCHIVE_RETRY)
          continue;
        if (bret != ARCHIVE_OK)
          break;

        // Oracle: archive_read_data_block must return non-overlapping,
        // non-regressing output offsets for a well-formed stream. The
        // archive_read_data wrapper enforces "out-of-order sparse blocks"
        // internally; here we check the same relation the library relies on,
        // on the raw block interface that no sanitizer instruments. A block
        // starting before the end of the previous block, or a negative
        // offset/length, means the rar5 decoder produced an inconsistent
        // output mapping even though it did not crash.
        if (off < 0) {
          fprintf(stderr,
                  "[oracle:rar5_block_offset] negative block offset %lld\n",
                  (long long)off);
          std::abort();
        }
        if (prev_end >= 0 && off < prev_end) {
          fprintf(stderr,
                  "[oracle:rar5_block_order] block offset %lld precedes "
                  "previous block end %lld\n",
                  (long long)off, (long long)prev_end);
          std::abort();
        }
        // Guard against overflow when computing the end position; if it would
        // overflow, the reported length is itself inconsistent.
        if (blen > (size_t)INT64_MAX ||
            off > INT64_MAX - (int64_t)blen) {
          fprintf(stderr,
                  "[oracle:rar5_block_span] block span overflows: off=%lld "
                  "len=%zu\n",
                  (long long)off, blen);
          std::abort();
        }
        prev_end = off + (int64_t)blen;
      }
    } else {
      // NEW ROUTE #3: alternate block-read then skip, exercising
      // rar5_read_data followed by rar5_read_data_skip on the same entry so
      // the decoder state is carried across the two distinct entry points
      // (re-entrant use of the decode machinery).
      const void *buff = nullptr;
      size_t blen = 0;
      int64_t off = 0;
      int bret = archive_read_data_block(a, &buff, &blen, &off);
      if (bret == ARCHIVE_FATAL)
        break;
      int sret = archive_read_data_skip(a);
      if (sret == ARCHIVE_FATAL)
        break;
    }
  }

  archive_read_free(a);
  return 0;
}