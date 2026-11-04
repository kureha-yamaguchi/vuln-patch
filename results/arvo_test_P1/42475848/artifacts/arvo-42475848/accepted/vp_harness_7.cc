#include <stddef.h>
#include <stdint.h>
#include <vector>

#include "archive.h"

#include <cstdio>
#include <cstdlib>
#include <cstring>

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
  // Keep the reference harness's bytes-to-API mapping: raw (data,size) are
  // fed to the reader callback unchanged, so the recorded PoC remains a valid
  // seed. We diverge on the ROUTE: narrow to rar5, then drive the parsed
  // state through archive_read_data_block + archive_read_data_skip, a
  // different dispatch into rar5_read_data / rar5_read_data_skip than the
  // generic archive_read_data zero-padding wrapper.
  struct archive *a = archive_read_new();
  if (a == NULL)
    return 0;

  // Enable all filters (so gzip/lzop/7zip SFX routes into crc32 remain
  // reachable), but register the rar5 format explicitly as the distinct
  // entry point this harness exercises.
  archive_read_support_filter_all(a);
  archive_read_support_format_rar5(a);
  // Also allow the other formats so mutated inputs can wander into the
  // 7zip header_bytes()->crc32 sibling route.
  archive_read_support_format_all(a);

  Buffer buffer = {data, size};
  if (archive_read_open(a, &buffer, NULL, reader_callback, NULL) !=
      ARCHIVE_OK) {
    archive_read_free(a);
    return 0;
  }

  struct archive_entry *entry;
  int header_count = 0;

  while (archive_read_next_header(a, &entry) == ARCHIVE_OK) {
    if (++header_count > 64)
      break;

    // Decide, from the input bytes, whether to skip this entry entirely
    // (driving rar5_read_data_skip -> the solid/skip-mode update_crc path)
    // or to read it block-by-block (driving rar5_read_data through the
    // archive_read_data_block dispatch).
    uint8_t mode = size ? data[(header_count) % size] : 0;

    if ((mode & 1) == 0) {
      // Route A: block-by-block reads via archive_read_data_block.
      // This reaches rar5_read_data -> uncompress_file -> do_uncompress_file
      // -> push_window_data -> push_data -> push_data_ready -> update_crc
      // -> crc32, the original crash chain, but entered through the
      // data_block virtual dispatch rather than the archive_read_data
      // posix-read wrapper.
      const void *block;
      size_t block_size;
      int64_t offset;
      int64_t prev_end = 0;
      int have_prev = 0;
      int iter = 0;

      for (;;) {
        int r = archive_read_data_block(a, &block, &block_size, &offset);
        if (r == ARCHIVE_EOF || r == ARCHIVE_FATAL || r == ARCHIVE_WARN)
          break;
        if (r != ARCHIVE_OK)
          break;

        // Oracle: push_data_ready() enforces output-stream continuity
        // (offset == last_offset + last_size). Any correct unpacker must
        // produce blocks whose [offset, offset+size) are non-overlapping and
        // monotonically non-decreasing. If the library hands us a block that
        // starts BEFORE the end of the previous one (an overlap), the window
        // bookkeeping that sizes the crc32 read is inconsistent — exactly the
        // class of state that drives the OOB read in crc32. Report it even if
        // no sanitizer fires.
        if (have_prev && block != NULL && block_size > 0) {
          if (offset < prev_end) {
            fprintf(stderr,
                    "[oracle:rar5-block-overlap] block offset %lld < previous "
                    "end %lld (size=%zu)\n",
                    (long long)offset, (long long)prev_end, block_size);
            std::abort();
          }
        }
        if (block != NULL && block_size > 0) {
          // Guard against overflow in the end computation itself.
          int64_t end = offset + (int64_t)block_size;
          if (end < offset) {
            fprintf(stderr,
                    "[oracle:rar5-block-offset-overflow] offset %lld + size "
                    "%zu overflows\n",
                    (long long)offset, block_size);
            std::abort();
          }
          prev_end = end;
          have_prev = 1;
        }

        if (++iter > 4096)
          break;
      }
    } else {
      // Route B: explicitly skip the entry, driving rar5_read_data_skip and
      // the skip_mode branch of update_crc (CHECK_CRC_ON_SOLID_SKIP path),
      // which the plain archive_read_data read loop does not exercise the
      // same way. Solid archives still fully process (and crc) data while
      // skipping, so this reaches the same crc32 frame along a sibling route.
      archive_read_data_skip(a);
    }
  }

  archive_read_free(a);
  return 0;
}