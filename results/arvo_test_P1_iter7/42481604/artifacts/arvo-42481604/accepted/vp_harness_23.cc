#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

#include "archive.h"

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
  if (size < 8)
    return 0;

  // Keep the reference harness's byte-to-API mapping for the PoC: the whole
  // (data,size) buffer is handed to archive_read_open via the reader callback,
  // no prefix consumed, no re-encoding. This keeps the recorded PoC valid.
  struct archive *a = archive_read_new();
  if (!a)
    return 0;

  // Restrict to RAR5 only (the region under analysis) so we don't wander into
  // unrelated format paths, and so the PoC's RAR5 signature is honoured.
  archive_read_support_filter_all(a);
  archive_read_support_format_rar5(a);

  Buffer buffer = {data, size};
  if (archive_read_open(a, &buffer, nullptr, reader_callback, nullptr) !=
      ARCHIVE_OK) {
    archive_read_free(a);
    return 0;
  }

  // Decide, from a fuzz byte, which decode-driving route to take per entry.
  // This opens the SKIP route: archive_read_data_skip -> rar5_read_data_skip
  // -> rar5_read_data (with skip_mode set) -> do_unpack -> uncompress_file
  // -> ... -> read_bits_16. That reaches the same bit-reader region through a
  // different public entry point and a different internal driver chain than the
  // archive_read_data path used by the accepted harnesses.
  const uint8_t route_selector = data[7];

  std::vector<uint8_t> data_buffer(getpagesize(), 0);

  int entries = 0;
  while (entries++ < 64) {
    struct archive_entry *entry = nullptr;
    int ret = archive_read_next_header(a, &entry);
    if (ret == ARCHIVE_EOF || ret == ARCHIVE_FATAL)
      break;
    if (ret == ARCHIVE_RETRY)
      continue;

    // Primary new route: drive the compressed stream via the skip path, which
    // sets rar->skip_mode and still runs the full decompressor (do_unpack ->
    // uncompress_file -> do_uncompress_file -> process_block ->
    // do_uncompress_block -> decode_number -> read_bits_16). Because skip_mode
    // bypasses the "written too many bytes" guard in rar5_read_data, this is a
    // distinct call path into the unchecked bit reader than archive_read_data.
    if (route_selector & 0x01) {
      int sret = archive_read_data_skip(a);
      if (sret == ARCHIVE_FATAL)
        break;
      // Also pull a little data afterwards on some inputs to exercise the
      // interplay between skip-mode decode state and the normal read path.
      if (route_selector & 0x02) {
        ssize_t r = archive_read_data(a, data_buffer.data(),
                                      data_buffer.size());
        if (r == ARCHIVE_FATAL)
          break;
      }
    } else {
      // Alternate route: archive_read_data_block, which calls rar5_read_data
      // directly (not via rar5_read_data_skip), another entry into the region
      // distinct from the plain archive_read_data loop.
      const void *blk = nullptr;
      size_t blk_sz = 0;
      la_int64_t blk_off = 0;
      int br;
      int guard = 0;
      while ((br = archive_read_data_block(a, &blk, &blk_sz, &blk_off)) ==
                 ARCHIVE_OK &&
             guard++ < 4096) {
        if (blk_sz == 0)
          break;
      }
      if (br == ARCHIVE_FATAL)
        break;
    }
  }

  archive_read_free(a);
  return 0;
}