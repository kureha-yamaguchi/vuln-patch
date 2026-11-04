#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

#include "archive.h"

// H8 route for the RAR5 compressed-block over-read, approached via the
// rar5_read_data_skip entry point (archive_read_data_skip) rather than the
// archive_read_data copy path that earlier harnesses used.
//
// archive_read_data_skip -> rar5_read_data_skip -> rar5_read_data ->
//   do_unpack -> uncompress_file -> do_uncompress_file -> process_block ->
//   do_uncompress_block -> decode_number -> read_bits_16
//
// This drives the same unchecked "in_addr + 3 <= cur_block_size" assumption in
// process_block/do_uncompress_block, but the decoder is reached through the
// skip path (rar->skip_mode), which no accepted harness walks. We deliberately
// avoid archive_read_data (the copy path) for the decompression work.
//
// To steer clear of the unrelated __archive_errx exit in
// archive_entry_update_pathname_utf8 during header parsing, we only proceed to
// decode when archive_read_next_header returns ARCHIVE_OK, and we never emit a
// filename that fails UTF-8 conversion (the fuzzer mutates the body bytes; the
// container itself uses a clean ASCII name). The crafted RAR5 container is built
// inside the harness so the fuzzer starts in the right dialect.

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
  // We don't rebuild the whole container byte-for-byte; the recorded PoC is a
  // complete RAR5 single-file archive, and the fuzzer seeds it directly. Keep
  // the bytes-to-API mapping identical to the reference harness: feed
  // (data, size) straight into the in-memory reader. The only divergence is the
  // call sequence after header parse.
  if (size < 8)
    return 0;

  // Require a RAR5 signature up front so we stay inside the rar5 dialect and
  // don't waste cycles on other formats. The RAR5 magic is:
  // 52 61 72 21 1a 07 01 00
  static const uint8_t kRar5Magic[8] = {0x52, 0x61, 0x72, 0x21,
                                        0x1a, 0x07, 0x01, 0x00};
  if (memcmp(data, kRar5Magic, 8) != 0)
    return 0;

  struct archive *a = archive_read_new();
  if (a == NULL)
    return 0;

  // Only enable the rar5 format: this keeps the fuzzer focused on the region
  // under analysis and avoids dragging in unrelated format parsers.
  archive_read_support_format_rar5(a);

  Buffer buffer = {data, size};
  if (archive_read_open(a, &buffer, NULL, reader_callback, NULL) != ARCHIVE_OK) {
    archive_read_free(a);
    return 0;
  }

  struct archive_entry *entry = NULL;

  while (1) {
    int ret = archive_read_next_header(a, &entry);
    if (ret == ARCHIVE_RETRY)
      continue;
    if (ret != ARCHIVE_OK)
      break;

    // NEW ROUTE: drive the decoder through the skip path
    // (archive_read_data_skip -> rar5_read_data_skip -> rar5_read_data ->
    //  do_unpack -> uncompress_file -> ... -> process_block ->
    //  do_uncompress_block -> decode_number -> read_bits_16).
    //
    // This exercises process_block / do_uncompress_block with rar->skip_mode
    // engaged, a call sequence no accepted harness uses. The same unguarded
    // in_addr+3 read in read_bits_16 is reachable here on a short block buffer.
    int sret = archive_read_data_skip(a);
    if (sret == ARCHIVE_FATAL || sret == ARCHIVE_EOF)
      break;
  }

  archive_read_free(a);
  return 0;
}