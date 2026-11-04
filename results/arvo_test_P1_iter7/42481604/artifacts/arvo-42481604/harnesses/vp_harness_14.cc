#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "archive.h"

namespace {

struct Buffer {
  const uint8_t *buf;
  size_t len;
};

ssize_t reader_callback(struct archive *a, void *client_data,
                        const void **block) {
  (void)a;
  Buffer *buffer = reinterpret_cast<Buffer *>(client_data);
  *block = buffer->buf;
  ssize_t len = (ssize_t)buffer->len;
  buffer->len = 0;
  return len;
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Need at least the RAR5 signature region to have any chance of being RAR5.
  if (size < 8)
    return 0;

  // ANCHOR: keep the PoC's bytes-to-API mapping intact. The reference harness
  // passes (data, size) straight through the reader callback as the archive
  // bytes, with no length prefix / re-encoding. We do the same so the recorded
  // 222-byte RAR5 PoC remains a valid seed.
  //
  // NEW ROUTE: instead of draining each entry with archive_read_data(), we
  // drive decompression through archive_read_data_skip() -> rar5_read_data_skip
  // -> rar5_read_data -> do_unpack -> uncompress_file -> ... -> process_block
  // -> do_uncompress_block -> decode_number -> read_bits_16. The skip path sets
  // rar->skip_mode and takes a different branch inside rar5_read_data than the
  // archive_read_data() route the existing harnesses walk, while still reaching
  // the same unguarded 3-byte read in read_bits_16 from process_block's
  // cur_block_size bound (H8). cur_block_size derives from block_size vs
  // file.bytes_remaining, both controlled by the fuzzed block header bytes.

  struct archive *a = archive_read_new();
  if (a == nullptr)
    return 0;

  // Register ONLY the rar5 format. This avoids wandering into unrelated
  // format detectors and keeps us on the compressed-block decode region.
  // (Filters disabled to keep the path tight and fast.)
  archive_read_support_format_rar5(a);

  Buffer buffer = {data, size};
  if (archive_read_open(a, &buffer, nullptr, reader_callback, nullptr) !=
      ARCHIVE_OK) {
    archive_read_free(a);
    return 0;
  }

  struct archive_entry *entry = nullptr;
  int header_count = 0;

  while (true) {
    int ret = archive_read_next_header(a, &entry);
    if (ret == ARCHIVE_EOF || ret == ARCHIVE_FATAL)
      break;
    if (ret == ARCHIVE_RETRY)
      continue;
    if (ret == ARCHIVE_WARN) {
      // header parsed with a warning; still try to drive the data path.
    } else if (ret != ARCHIVE_OK) {
      break;
    }

    // Bound the number of headers we handle per input so a pathological
    // archive can't make a single execution run forever.
    if (++header_count > 64)
      break;

    // PRIMARY NEW ROUTE: skip the entry's data. For RAR5 compressed entries
    // this calls rar5_read_data_skip(), which repeatedly invokes
    // rar5_read_data() in skip_mode -> do_unpack() -> the full bit-reader
    // decode chain, reaching read_bits_16 from process_block along a path the
    // existing archive_read_data()-based harnesses never exercise.
    int sret = archive_read_data_skip(a);
    if (sret == ARCHIVE_FATAL)
      break;
    // ARCHIVE_OK / ARCHIVE_WARN / ARCHIVE_EOF: continue to next header.
  }

  archive_read_free(a);
  return 0;
}