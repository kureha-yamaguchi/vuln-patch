#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <unistd.h>

#include "archive.h"
#include "archive_entry.h"

// Reader callback: hand the whole buffer once, then signal EOF.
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

// This harness anchors on the recorded PoC byte-to-API mapping (raw (data,size)
// handed straight to archive_read via a single-shot reader callback), but it
// diverges from the reference harness in the call SEQUENCE it drives the parsed
// state through:
//
//   * It deliberately uses archive_read_data_skip() between headers (route-in
//     via process_base_block -> rar5_read_data_skip, the skip path that reaches
//     circular_memcpy through the solid-archive extract-and-discard branch),
//     instead of draining with archive_read_data(). For solid rar5 archives the
//     skip path is what forces do_uncompress_file / apply_filters to run on a
//     window buffer that may be smaller than a filter's block_length.
//
//   * It also interleaves archive_read_data_block() calls, exercising a
//     different public entry (archive_virtual.c:158) into the same unpack region
//     so the innermost stack to any fault differs from the plain read_data path.
//
//   * ORACLE: it enforces an invariant no sanitizer checks — that the byte
//     offsets reported by archive_read_data_block for a single entry are
//     monotonically non-decreasing and that the cumulative decoded size never
//     exceeds the entry's declared size. A filter that writes past window bounds
//     (the root cause: filter block_length / block_start not validated against
//     the actual window buffer) can surface as a bogus offset/size relation even
//     when ASan does not trip, catching a fix that merely resizes the memcpy.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size < 8)
    return 0;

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

  // Use the low byte of the input to pick which draining strategy we drive the
  // decoded state through, so mutations explore multiple call sequences into the
  // same filter/unpack region.
  const uint8_t mode = data[0];

  struct archive_entry *entry;
  int header_count = 0;

  while (archive_read_next_header(a, &entry) == ARCHIVE_OK) {
    if (++header_count > 4096)
      break;

    int64_t declared_size = -1;
    if (archive_entry_size_is_set(entry))
      declared_size = archive_entry_size(entry);

    switch (mode & 0x3) {
      case 0: {
        // Skip path: drives the solid-archive extract-and-discard branch
        // (rar5_read_data_skip -> rar5_read_data -> uncompress_file).
        int r = archive_read_data_skip(a);
        if (r == ARCHIVE_FATAL)
          goto done;
        break;
      }
      case 1: {
        // Block path: different public entry into the unpack region, so the
        // stack to any fault differs from the reference read_data path.
        const void *buff;
        size_t blk;
        int64_t off;
        int64_t prev_off = -1;
        int64_t total = 0;
        int r;
        int iters = 0;
        while ((r = archive_read_data_block(a, &buff, &blk, &off)) ==
               ARCHIVE_OK) {
          if (++iters > 1 << 20)
            break;

          // [oracle:rar5_block_offset_monotonic] offsets within one entry must
          // not go backwards.
          if (off < prev_off) {
            fprintf(stderr,
                    "[oracle:rar5_block_offset_monotonic] offset went "
                    "backwards: %lld < %lld\n",
                    (long long)off, (long long)prev_off);
            std::abort();
          }
          prev_off = off;

          total += (int64_t)blk;

          // [oracle:rar5_block_size_bound] cumulative decoded bytes must not
          // exceed the declared entry size for a well-formed archive.
          if (declared_size >= 0 && total > declared_size) {
            fprintf(stderr,
                    "[oracle:rar5_block_size_bound] decoded %lld bytes exceeds "
                    "declared size %lld\n",
                    (long long)total, (long long)declared_size);
            std::abort();
          }
        }
        if (r == ARCHIVE_FATAL)
          goto done;
        break;
      }
      default: {
        // Plain read path, but with a tiny sink buffer so the unpacker has to
        // iterate across many chunks — stresses last_write_ptr/write_ptr
        // bookkeeping that feeds the filter block bounds.
        uint8_t sink[64];
        ssize_t r;
        int iters = 0;
        while ((r = archive_read_data(a, sink, sizeof(sink))) > 0) {
          if (++iters > 1 << 20)
            break;
        }
        if (r == ARCHIVE_FATAL)
          goto done;
        break;
      }
    }
  }

done:
  archive_read_free(a);
  return 0;
}