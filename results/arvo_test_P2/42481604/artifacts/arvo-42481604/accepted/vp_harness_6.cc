#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <unistd.h>
#include <vector>

#include "archive.h"
#include "archive_entry.h"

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
  struct archive *a = archive_read_new();
  if (a == nullptr)
    return 0;

  // Use RAR5 specifically to steer into the touched region, plus filters.
  archive_read_support_filter_all(a);
  archive_read_support_format_rar5(a);
  archive_read_support_format_all(a);

  // Keep the reference harness's exact byte-to-API mapping: whole (data,size)
  // handed to the reader callback in one shot, no prefix, no re-encoding.
  Buffer buffer = {data, size};
  if (archive_read_open(a, &buffer, nullptr, reader_callback, nullptr) !=
      ARCHIVE_OK) {
    archive_read_free(a);
    return 0;
  }

  std::vector<uint8_t> data_buffer(getpagesize(), 0);
  struct archive_entry *entry = nullptr;

  while (1) {
    int ret = archive_read_next_header(a, &entry);
    if (ret == ARCHIVE_EOF || ret == ARCHIVE_FATAL)
      break;
    if (ret == ARCHIVE_RETRY)
      continue;

    // NEW ROUTE: alternate skipping and reading to drive the uncompressor
    // through rar5_read_data_skip -> skip_unprocessed_bytes (the touched
    // function) and rar5_read_data, instead of only archive_read_data.
    //
    // Interleave: first try to skip (exercises the skip/merge path), then
    // read remaining data (exercises the decompression path). This reaches
    // read_bits_16 / decode_number along a path the accepted harnesses do
    // not take, because they only ever call archive_read_data.
    la_ssize_t r;

    // Read a little data first so that some block state is established.
    r = archive_read_data(a, data_buffer.data(), data_buffer.size());

    // Now skip the rest of the entry. This routes into
    // rar5_read_data_skip -> rar5_read_data -> do_unpack -> uncompress_file,
    // i.e. the same compressed-block machinery via the skip entry point.
    int skip_ret = archive_read_data_skip(a);
    if (skip_ret == ARCHIVE_FATAL)
      break;

    // If skipping completed the entry we move on; otherwise continue draining.
    if (r > 0) {
      while ((r = archive_read_data(a, data_buffer.data(),
                                    data_buffer.size())) > 0)
        ;
      if (r == ARCHIVE_FATAL)
        break;
    }
  }

  archive_read_free(a);
  return 0;
}