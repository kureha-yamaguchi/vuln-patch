#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <vector>

#include "archive.h"
#include "archive_entry.h"

// Reader callback identical in spirit to the reference harness: hand the whole
// buffer to libarchive in one shot, then report EOF on subsequent reads.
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

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *buf, size_t len) {
  // Keep the reference harness's byte-to-API mapping EXACTLY: the raw
  // (buf, len) is the archive image, fed through the same in-memory reader.
  struct archive *a = archive_read_new();
  if (a == NULL)
    return 0;

  archive_read_support_filter_all(a);
  archive_read_support_format_all(a);

  Buffer buffer = {buf, len};
  if (archive_read_open(a, &buffer, NULL, reader_callback, NULL) != ARCHIVE_OK) {
    archive_read_free(a);
    return 0;
  }

  // Use a single byte of the input to pick which public data-extraction route
  // we drive the RAR5 decompressor through. Every branch ultimately reaches
  // do_unpack -> uncompress_file -> process_block -> do_uncompress_block, where
  // decode_code_length / decode_number / read_bits_16 run on the short block
  // buffer. The route selector only changes WHICH public entry point pumps the
  // decoder, opening paths the archive_read_data-only harnesses never take.
  unsigned route = (len > 0) ? (buf[0] & 0x3u) : 0u;

  std::vector<uint8_t> data_buffer(65536, 0);
  struct archive_entry *entry = NULL;

  int header_count = 0;
  while (header_count < 64) {
    int ret = archive_read_next_header(a, &entry);
    if (ret == ARCHIVE_EOF || ret == ARCHIVE_FATAL)
      break;
    if (ret == ARCHIVE_RETRY)
      continue;
    header_count++;

    switch (route) {
      case 0: {
        // Route A: archive_read_data_block — a public entry point not used by
        // the accepted harnesses. This drives rar5_read_data via
        // archive_read_data_block -> do_unpack directly (no POSIX-read framing
        // copy loop in between), reaching the decode region along a distinct
        // call path.
        const void *block = NULL;
        size_t bsize = 0;
        la_int64_t boff = 0;
        int r;
        int guard = 0;
        while ((r = archive_read_data_block(a, &block, &bsize, &boff)) ==
               ARCHIVE_OK) {
          if (bsize == 0)
            break;
          if (++guard > 4096)
            break;
        }
        if (r == ARCHIVE_FATAL)
          goto done;
        break;
      }

      case 1: {
        // Route B: archive_read_data_skip — drives rar5_read_data_skip, which
        // calls rar5_read_data in skip mode, pumping the same decompressor
        // through a branch the data-reading harnesses never exercise.
        int r = archive_read_data_skip(a);
        if (r == ARCHIVE_FATAL)
          goto done;
        break;
      }

      case 2: {
        // Route C: interleave block reads and skips so the decoder is re-entered
        // across block boundaries in skip/non-skip transitions — exercising the
        // block_parsing_finished reuse path and the in_addr/bit_addr carry that
        // feeds read_bits_16 near the buffer end.
        const void *block = NULL;
        size_t bsize = 0;
        la_int64_t boff = 0;
        int r = archive_read_data_block(a, &block, &bsize, &boff);
        if (r == ARCHIVE_FATAL)
          goto done;
        r = archive_read_data_skip(a);
        if (r == ARCHIVE_FATAL)
          goto done;
        break;
      }

      default: {
        // Route D: the reference mapping — archive_read_data draining loop.
        // This is the anchor: on the vulnerable build the recorded PoC reaches
        // read_bits_16 here exactly as in the original crash.
        la_ssize_t r;
        int guard = 0;
        while ((r = archive_read_data(a, data_buffer.data(),
                                      data_buffer.size())) > 0) {
          if (++guard > 4096)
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