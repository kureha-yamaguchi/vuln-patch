#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

#include "archive.h"
#include "archive_entry.h"

// Reader callback matching the reference harness's byte-to-API mapping:
// hand the whole buffer over in one shot, so the recorded PoC bytes reach
// the RAR5 parser exactly as they do in libarchive_fuzzer.cc.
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
  // Carve a single control byte off the front to steer WHICH data-pull
  // route we drive the decoder through, but still feed the ENTIRE (data,size)
  // to the parser so the PoC byte-to-API mapping is preserved. We do not
  // consume a prefix from the stream the library sees: Buffer points at the
  // full (data, size).
  const uint8_t mode = size > 0 ? data[0] : 0;

  struct archive *a = archive_read_new();
  if (!a)
    return 0;

  // Register the RAR5 dialect explicitly (in addition to the generic
  // registration) so the fuzzer starts inside the right format handler.
  archive_read_support_filter_all(a);
  archive_read_support_format_all(a);
  archive_read_support_format_rar5(a);

  Buffer buffer = {data, size};
  if (archive_read_open(a, &buffer, NULL, reader_callback, NULL) != ARCHIVE_OK) {
    archive_read_free(a);
    return 0;
  }

  struct archive_entry *entry;
  std::vector<uint8_t> scratch(getpagesize(), 0);

  while (1) {
    int ret = archive_read_next_header(a, &entry);
    if (ret == ARCHIVE_EOF || ret == ARCHIVE_FATAL)
      break;
    if (ret == ARCHIVE_RETRY)
      continue;

    // ROUTE SELECTION.
    //
    // The reference harness always drives archive_read_data(), which flows
    // into rar5_read_data -> do_unpack -> uncompress_file ->
    // do_uncompress_file -> process_block -> do_uncompress_block ->
    // decode_number/decode_code_length -> read_bits_16.
    //
    // Here we additionally reach the SAME decode chain through the
    // archive_read_data_block() public entry point (not called by any
    // accepted harness as the primary driver), which pulls blocks directly
    // via rar5_read_data. Each block pull re-enters do_uncompress_block and
    // thus decode_code_length for num>=262 length codes.
    switch (mode & 0x3) {
      case 0: {
        // Anchor route: identical to the reference harness, so the recorded
        // PoC still reaches read_bits_16 the same way.
        la_ssize_t r;
        while ((r = archive_read_data(a, scratch.data(), scratch.size())) > 0)
          ;
        if (r == ARCHIVE_FATAL)
          goto done;
        break;
      }
      case 1: {
        // NEW ROUTE: pull via archive_read_data_block. This drives
        // rar5_read_data (and the whole do_uncompress_block decode chain)
        // block-by-block, a distinct entry path into decode_code_length.
        const void *b;
        size_t blen;
        la_int64_t off;
        int rb;
        while ((rb = archive_read_data_block(a, &b, &blen, &off)) ==
               ARCHIVE_OK) {
          if (blen == 0)
            break;
        }
        if (rb == ARCHIVE_FATAL)
          goto done;
        break;
      }
      case 2: {
        // Mixed route: one block pull to prime decoder state (advancing the
        // bit cursor near the block end through do_uncompress_block), then
        // finish via archive_read_data so decode_code_length is re-entered
        // with in_addr already pushed toward cur_block_size.
        const void *b;
        size_t blen;
        la_int64_t off;
        int rb = archive_read_data_block(a, &b, &blen, &off);
        if (rb == ARCHIVE_FATAL)
          goto done;
        la_ssize_t r;
        while ((r = archive_read_data(a, scratch.data(), scratch.size())) > 0)
          ;
        if (r == ARCHIVE_FATAL)
          goto done;
        break;
      }
      default: {
        // Skip route: exercises rar5_read_data_skip, which calls
        // rar5_read_data internally and can drive do_uncompress_block to
        // consume the crafted block for a short-buffer over-read on a
        // different caller of the shared bits cursor.
        if (archive_read_data_skip(a) == ARCHIVE_FATAL)
          goto done;
        break;
      }
    }
  }

done:
  archive_read_free(a);
  return 0;
}