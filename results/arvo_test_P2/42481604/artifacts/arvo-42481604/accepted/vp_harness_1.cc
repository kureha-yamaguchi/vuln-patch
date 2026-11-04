#include <stddef.h>
#include <stdint.h>
#include <vector>

#include "archive.h"
#include "archive_entry.h"

// This harness drives the RAR5 decompression path directly:
//   archive_read_next_header -> archive_read_data -> rar5_read_data
//     -> do_unpack -> uncompress_file -> do_uncompress_file -> process_block
//       -> do_uncompress_block -> decode_number -> read_bits_16
//
// The patched region (process_base_block header-size sanity check) gates
// how blocks are parsed; a sibling bug may still exist in the read_bits_16 /
// decode_number path where block size / in_addr bounds are trusted.
//
// We keep the reference harness's bytes->API mapping (the raw (data,size)
// buffer is the archive image fed through the memory reader callback), so the
// recorded PoC remains a valid seed. We diverge by:
//   - forcing format to rar5 specifically, and
//   - draining archive_read_data in small, odd-sized chunks and across
//     multiple entries, re-entering the decompressor repeatedly so that the
//     block_parsing_finished / in_addr state is driven through more states.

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

  // Use a few leading bytes (without consuming them from the image — the
  // image is still the full (data,size) buffer) to vary the read-chunk size
  // so the decompressor is re-entered at different boundaries.
  size_t chunk = 1 + (size_t)(data[0] & 0x3f); // 1..64
  if (chunk == 0) chunk = 1;

  struct archive *a = archive_read_new();
  if (a == NULL)
    return 0;

  archive_read_support_filter_all(a);
  // Direct route in: target the rar5 format specifically.
  archive_read_support_format_rar5(a);
  // Also allow generic format detection as a fallback so mutated inputs that
  // drift away from rar5 still exercise the open path.
  archive_read_support_format_all(a);

  Buffer buffer = {data, size};
  if (archive_read_open(a, &buffer, NULL, reader_callback, NULL) != ARCHIVE_OK) {
    archive_read_free(a);
    return 0;
  }

  std::vector<uint8_t> data_buffer(chunk, 0);

  struct archive_entry *entry;
  int header_count = 0;
  while (header_count < 64) {
    int ret = archive_read_next_header(a, &entry);
    if (ret == ARCHIVE_EOF || ret == ARCHIVE_FATAL)
      break;
    if (ret == ARCHIVE_RETRY)
      continue;

    header_count++;

    // Drain the entry's data in small chunks. Each archive_read_data call can
    // re-enter rar5_read_data -> ... -> do_uncompress_block -> read_bits_16,
    // continuing the decompression from the saved in_addr/bit_addr state.
    la_ssize_t r;
    int iterations = 0;
    while ((r = archive_read_data(a, data_buffer.data(),
                                  data_buffer.size())) > 0) {
      if (++iterations > 100000)
        break;
    }
    if (r == ARCHIVE_FATAL)
      break;
  }

  archive_read_free(a);
  return 0;
}