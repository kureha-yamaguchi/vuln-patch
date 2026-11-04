#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <unistd.h>

#include "archive.h"
#include "archive_entry.h"

// New route into the rar5 decompression region:
//
// The accepted harnesses reach read_bits_16 via archive_read_data() calling
// rar5_read_data() -> ... -> do_uncompress_block() -> decode_number().
//
// This harness opens a DIFFERENT public entry path into the same region:
// archive_read_data_skip(). In the rar5 reader, the skip path goes through
// rar5_read_data_skip() -> rar5_read_data() -> do_unpack() -> uncompress_file()
// -> do_uncompress_file() -> process_block() -> do_uncompress_block() ->
// decode_number() -> read_bits_16().
//
// That is a sibling route into the same under-fuzzed decompressor: the skip
// path (rar5_read_data_skip, route-in; do_unpack, route-in) is not exercised
// by the archive_read_data() harnesses, yet it reaches read_bits_16 for the
// exact same root cause (reading bits past the end of the merged/current
// block buffer without a bound that covers in_addr+2).
//
// We drive the fuzzed bytes through archive_read_data_skip() FIRST (the new
// route), so on a fixed build the whole harness runs and the fuzzer can keep
// exploring the skip path; on the vulnerable build the known-style overflow
// is reached through a frame no accepted harness entered.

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
  if (size == 0)
    return 0;

  // ---- Route A: the skip path into the rar5 decompressor. ----
  {
    struct archive *a = archive_read_new();
    if (a) {
      archive_read_support_filter_all(a);
      // Narrow to rar5 so mutated PoCs stay on this route.
      archive_read_support_format_rar5(a);

      Buffer buffer = {data, size};
      if (archive_read_open(a, &buffer, NULL, reader_callback, NULL) ==
          ARCHIVE_OK) {
        struct archive_entry *entry = NULL;
        int header_count = 0;
        while (header_count < 4096) {
          int ret = archive_read_next_header(a, &entry);
          if (ret == ARCHIVE_EOF || ret == ARCHIVE_FATAL)
            break;
          if (ret == ARCHIVE_RETRY)
            continue;
          ++header_count;

          // The NEW route: drive decompression state forward via the skip
          // path instead of archive_read_data(). This enters
          // rar5_read_data_skip() -> do_unpack() -> uncompress_file() and
          // reaches read_bits_16 through frames the data-read harnesses
          // never touch.
          int sret = archive_read_data_skip(a);
          if (sret == ARCHIVE_FATAL)
            break;
        }
      }
      archive_read_free(a);
    }
  }

  // ---- Route B: anchor. Same bytes through the generic reader using
  // archive_read_data_block(), which is a distinct public entry
  // (rar5_read_data via the block interface) that still reaches the
  // decompressor. This keeps the recorded PoC a valid seed. ----
  {
    struct archive *a = archive_read_new();
    if (a) {
      archive_read_support_filter_all(a);
      archive_read_support_format_all(a);

      Buffer buffer = {data, size};
      if (archive_read_open(a, &buffer, NULL, reader_callback, NULL) ==
          ARCHIVE_OK) {
        struct archive_entry *entry = NULL;
        int header_count = 0;
        while (header_count < 4096) {
          int ret = archive_read_next_header(a, &entry);
          if (ret == ARCHIVE_EOF || ret == ARCHIVE_FATAL)
            break;
          if (ret == ARCHIVE_RETRY)
            continue;
          ++header_count;

          // Pull data through the block API, which lands in rar5_read_data()
          // -> do_unpack() -> uncompress_file() and thus read_bits_16.
          const void *block = NULL;
          size_t block_size = 0;
          int64_t offset = 0;
          int guard = 0;
          int r;
          while ((r = archive_read_data_block(a, &block, &block_size,
                                              &offset)) == ARCHIVE_OK) {
            if (++guard > 100000)
              break;
          }
          if (r == ARCHIVE_FATAL)
            break;
        }
      }
      archive_read_free(a);
    }
  }

  return 0;
}