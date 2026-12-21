#include <stddef.h>
#include <stdint.h>
#include <vector>
#include "archive.h"

namespace {

struct Buffer {
  const uint8_t *buf;
  size_t len;
};

ssize_t reader_callback(struct archive *, void *client_data,
                        const void **block) {
  Buffer *buffer = static_cast<Buffer *>(client_data);
  *block = buffer->buf;
  const ssize_t len = static_cast<ssize_t>(buffer->len);
  buffer->len = 0;
  return len;
}

uint32_t read32(const uint8_t *p) {
  return uint32_t(p[0]) | (uint32_t(p[1]) << 8) |
         (uint32_t(p[2]) << 16) | (uint32_t(p[3]) << 24);
}

void put32(std::vector<uint8_t> &out, uint32_t value) {
  for (unsigned i = 0; i != 4; ++i)
    out.push_back(static_cast<uint8_t>(value >> (8 * i)));
}

void put_vint(std::vector<uint8_t> &out, uint64_t value) {
  do {
    uint8_t byte = static_cast<uint8_t>(value & 0x7f);
    value >>= 7;
    if (value)
      byte |= 0x80;
    out.push_back(byte);
  } while (value);
}

uint32_t header_crc(const std::vector<uint8_t> &bytes) {
  static uint32_t table[256];
  static bool initialized = false;
  if (!initialized) {
    for (unsigned i = 0; i != 256; ++i) {
      uint32_t c = i;
      for (unsigned bit = 0; bit != 8; ++bit)
        c = (c >> 1) ^ ((c & 1) ? 0xedb88320U : 0);
      table[i] = c;
    }
    initialized = true;
  }

  uint32_t crc = 0xffffffffU;
  for (uint8_t byte : bytes)
    crc = table[(crc ^ byte) & 0xff] ^ (crc >> 8);
  return crc ^ 0xffffffffU;
}

void put_header(std::vector<uint8_t> &archive_bytes,
                const std::vector<uint8_t> &body) {
  std::vector<uint8_t> checked;
  put_vint(checked, body.size());
  checked.insert(checked.end(), body.begin(), body.end());
  put32(archive_bytes, header_crc(checked));
  archive_bytes.insert(archive_bytes.end(), checked.begin(), checked.end());
}

std::vector<uint8_t> make_rar5_variant(const uint8_t *data, size_t size) {
  const uint8_t signature[] = {'R', 'a', 'r', '!', 0x1a, 0x07, 0x01, 0x00};
  std::vector<uint8_t> result(signature, signature + sizeof(signature));

  // Main header: type, header flags, archive flags.
  put_header(result, std::vector<uint8_t>{1, 0, 0});

  // Preserve a substantial mutated compressed stream. The two full-width
  // values are also encoded into its tail, where filter-bearing streams can
  // consume them as filter position and length data.
  const uint32_t filter_position = read32(data + 2);
  const uint32_t filter_length = read32(data + 6);
  const size_t payload_begin =
      size > 96 ? 32 + (data[12] & 31) : 0;
  std::vector<uint8_t> packed(data + payload_begin, data + size);
  put_vint(packed, filter_position);
  put_vint(packed, filter_length);

  std::vector<uint8_t> file;
  put_vint(file, 2);                  // File header.
  put_vint(file, 2);                  // Data-size field is present.
  put_vint(file, packed.size());
  put_vint(file, 4);                  // Stored file CRC32 is present.
  put_vint(file, uint32_t(data[0]) | (uint32_t(data[1]) << 8));
  put_vint(file, 0x20);               // File attributes.
  put32(file, read32(data + 8) | 1U);
  put_vint(file, 3U << 7);            // Compressed method, minimum window.
  put_vint(file, 1);                  // Host OS.
  put_vint(file, 1);                  // Name length.
  file.push_back('f');
  put_header(result, file);

  result.insert(result.end(), packed.begin(), packed.end());
  put_header(result, std::vector<uint8_t>{5, 0});  // End header.
  return result;
}

void exercise_variant(const uint8_t *data, size_t size) {
  if (size < 16 || size > 131072)
    return;

  std::vector<uint8_t> bytes = make_rar5_variant(data, size);
  struct archive *a = archive_read_new();
  if (!a)
    return;

  archive_read_support_filter_all(a);
  // Register the RAR reader through a different public entry point before
  // opening the constructed RAR5 stream.
  archive_read_support_format_by_code(a, ARCHIVE_FORMAT_RAR);

  if (archive_read_open_memory(a, bytes.data(), bytes.size()) == ARCHIVE_OK) {
    struct archive_entry *entry;
    if (archive_read_next_header(a, &entry) == ARCHIVE_OK) {
      const void *block;
      size_t block_size;
      la_int64_t offset;
      for (unsigned i = 0; i != 128; ++i) {
        int status = archive_read_data_block(a, &block, &block_size, &offset);
        if (status != ARCHIVE_OK || block_size == 0)
          break;
      }
      // Drain any remaining compressed data through the skip entry point.
      archive_read_data_skip(a);
    }
  }
  archive_read_free(a);
}

void exercise_original_skip(const uint8_t *data, size_t size) {
  struct archive *a = archive_read_new();
  if (!a)
    return;
  archive_read_support_filter_all(a);
  archive_read_support_format_all(a);

  Buffer buffer = {data, size};
  if (archive_read_open(a, &buffer, NULL, reader_callback, NULL) ==
      ARCHIVE_OK) {
    struct archive_entry *entry;
    if (archive_read_next_header(a, &entry) == ARCHIVE_OK)
      archive_read_data_skip(a);
  }
  archive_read_free(a);
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Exercise the constructed compressed-file route before the original seed
  // can reach its already-known checksum crash.
  exercise_variant(data, size);
  exercise_original_skip(data, size);

  // Keep the recorded PoC's original bytes-to-reader mapping unchanged.
  struct archive *a = archive_read_new();
  if (!a)
    return 0;
  archive_read_support_filter_all(a);
  archive_read_support_format_all(a);

  Buffer buffer = {data, size};
  if (archive_read_open(a, &buffer, NULL, reader_callback, NULL) ==
      ARCHIVE_OK) {
    struct archive_entry *entry;
    for (unsigned header = 0; header != 16 &&
                              archive_read_next_header(a, &entry) == ARCHIVE_OK;
         ++header) {
      const void *block;
      size_t block_size;
      la_int64_t offset;
      int status = ARCHIVE_OK;
      for (unsigned i = 0; i != 256; ++i) {
        status = archive_read_data_block(a, &block, &block_size, &offset);
        if (status != ARCHIVE_OK || block_size == 0)
          break;
      }
      if (status == ARCHIVE_FATAL)
        break;
    }
  }
  archive_read_free(a);
  return 0;
}