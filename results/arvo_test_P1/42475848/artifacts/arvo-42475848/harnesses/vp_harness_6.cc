#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

#include "archive.h"
#include "archive_entry.h"

// Reader callback matching the reference harness's bytes-to-API mapping:
// the whole (data,size) buffer is handed to libarchive once, verbatim.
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
  // Anchor: identical byte mapping to the reference harness so the recorded
  // PoC remains a valid seed. We do NOT re-encode or prefix the input.
  struct archive *a = archive_read_new();
  if (a == NULL)
    return 0;

  archive_read_support_filter_all(a);
  archive_read_support_format_all(a);

  Buffer buffer = {data, size};
  if (archive_read_open(a, &buffer, NULL, reader_callback, NULL) != ARCHIVE_OK) {
    archive_read_free(a);
    return 0;
  }

  // Use one byte of the input to choose between two divergent drive modes,
  // so the fuzzer can explore both the "skip" route and the "block" route
  // into the same rar5 unpack region. Both ultimately feed push_data_ready /
  // update_crc / crc32, but through call chains the reference harness never
  // takes (archive_read_data_skip -> rar5_read_data_skip -> do_unpack, and
  // archive_read_data_block -> rar5_read_data with explicit offset tracking).
  const int mode = size ? (data[0] & 1) : 0;

  struct archive_entry *entry;
  int header_count = 0;

  while (archive_read_next_header(a, &entry) == ARCHIVE_OK) {
    header_count++;

    if (mode == 0) {
      // Route A: drive full unpack via archive_read_data_block and track
      // the returned (offset, size) blocks. This reaches rar5_read_data ->
      // use_data/do_unpack -> uncompress_file -> do_uncompress_file ->
      // push_window_data -> push_data -> push_data_ready -> update_crc.
      //
      // Oracle: push_data_ready enforces that output blocks are contiguous
      //   offset == last_offset + last_size
      // The public archive_read_data_block API exposes (offset, size) of
      // each returned block. Any correct unpacker must hand back blocks whose
      // offsets are monotonically non-decreasing and never negative. A
      // negative offset or an offset that jumps backwards indicates the same
      // geometry corruption that makes update_crc/crc32 walk off memory.
      const void *block = NULL;
      size_t block_size = 0;
      int64_t block_off = 0;
      int64_t prev_end = 0;
      bool have_prev = false;
      int r;

      while ((r = archive_read_data_block(a, &block, &block_size,
                                          &block_off)) == ARCHIVE_OK) {
        if (block_off < 0) {
          fprintf(stderr,
                  "[oracle:neg_offset] rar5 returned negative block offset "
                  "%lld size %zu\n",
                  (long long)block_off, block_size);
          std::abort();
        }
        if (have_prev && block_off < prev_end) {
          fprintf(stderr,
                  "[oracle:nonmonotonic] rar5 block offset %lld < previous "
                  "end %lld (size %zu)\n",
                  (long long)block_off, (long long)prev_end, block_size);
          std::abort();
        }
        // Detect integer overflow in the end computation, which mirrors the
        // last_offset+last_size sanity relation inside push_data_ready.
        if (block_off > 0 &&
            (int64_t)block_size > (int64_t)(INT64_MAX - block_off)) {
          fprintf(stderr,
                  "[oracle:end_overflow] rar5 block offset %lld + size %zu "
                  "overflows\n",
                  (long long)block_off, block_size);
          std::abort();
        }
        prev_end = block_off + (int64_t)block_size;
        have_prev = true;
      }
      if (r == ARCHIVE_FATAL)
        break;
    } else {
      // Route B: NEW route not taken by the reference harness on this corpus.
      // archive_read_data_skip drives rar5_read_data_skip -> do_unpack ->
      // uncompress_file, which for solid streams performs FULL processing
      // (building the window) and, via do_unstore_file / push_data_ready,
      // still calls update_crc -> crc32 even while skipping. This reaches the
      // same crc32 frame through a call path the fix may not have hardened.
      int r = archive_read_data_skip(a);
      if (r == ARCHIVE_FATAL)
        break;

      // After a skip, attempt a direct data read on the next entry mix to
      // exercise re-entrant use of the unpack state.
      std::vector<uint8_t> scratch(4096, 0);
      ssize_t rr;
      while ((rr = archive_read_data(a, scratch.data(), scratch.size())) > 0)
        ;
      if (rr == ARCHIVE_FATAL)
        break;
    }

    if (header_count > 4096)
      break;
  }

  archive_read_free(a);
  return 0;
}