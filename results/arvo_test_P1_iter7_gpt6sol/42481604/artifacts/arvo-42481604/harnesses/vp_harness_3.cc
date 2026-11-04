#include <stddef.h>
#include <stdint.h>
#include <vector>

#include "archive.h"

struct Buffer {
  const uint8_t *buf;
  size_t len;
};

static ssize_t reader_callback(struct archive *, void *client_data,
                               const void **block) {
  Buffer *buffer = reinterpret_cast<Buffer *>(client_data);
  *block = buffer->buf;
  ssize_t len = buffer->len;
  buffer->len = 0;
  return len;
}

static void append_vint(std::vector<uint8_t> &out, uint64_t value) {
  do {
    uint8_t byte = static_cast<uint8_t>(value & 0x7f);
    value >>= 7;
    out.push_back(byte | (value ? 0x80 : 0));
  } while (value);
}

static void append_header(std::vector<uint8_t> &out,
                          const std::vector<uint8_t> &body) {
  std::vector<uint8_t> header;
  append_vint(header, body.size());
  header.insert(header.end(), body.begin(), body.end());

  uint32_t crc = 0xffffffffU;
  for (uint8_t byte : header) {
    crc ^= byte;
    for (unsigned bit = 0; bit < 8; ++bit)
      crc = (crc >> 1) ^ ((crc & 1) ? 0xedb88320U : 0);
  }
  crc = ~crc;
  for (unsigned i = 0; i < 4; ++i)
    out.push_back(static_cast<uint8_t>(crc >> (8 * i)));
  out.insert(out.end(), header.begin(), header.end());
}

static std::vector<uint8_t> make_table_stream(const uint8_t *data,
                                               size_t size) {
  std::vector<uint8_t> archive = {
      0x52, 0x61, 0x72, 0x21, 0x1a, 0x07, 0x01, 0x00
  };

  // RAR5 main header: type, header flags, archive flags.
  append_header(archive, {1, 0, 0});

  // Sixteen four-bit code-length symbols form a complete first-level
  // Huffman table. The following, fuzz-controlled bytes are the
  // code-length stream decoded through parse_tables -> decode_number.
  std::vector<uint8_t> payload(8, 0x44);
  payload.push_back(0);
  payload.push_back(0);

  const size_t stream_size = size ? data[0] : 0;  // Entire byte range.
  for (size_t i = 0; i < stream_size; ++i)
    payload.push_back(size ? data[(i + 1) % size] : 0);

  const bool two_size_bytes = payload.size() > 255;
  const uint8_t flags = static_cast<uint8_t>(
      0xc0 | (size > 1 ? (data[1] & 7) : 0) |
      (two_size_bytes ? 0x08 : 0));
  uint8_t checksum = static_cast<uint8_t>(
      0x5a ^ flags ^ static_cast<uint8_t>(payload.size()));
  if (two_size_bytes)
    checksum ^= static_cast<uint8_t>(payload.size() >> 8);

  std::vector<uint8_t> block = {flags, checksum,
                                static_cast<uint8_t>(payload.size())};
  if (two_size_bytes)
    block.push_back(static_cast<uint8_t>(payload.size() >> 8));
  block.insert(block.end(), payload.begin(), payload.end());

  // RAR5 file header: data-size flag, packed size, ordinary file,
  // unpacked size, attributes, compressed method, OS and name.
  std::vector<uint8_t> file = {2, 2};
  append_vint(file, block.size());
  append_vint(file, 0);
  append_vint(file, 4096);
  append_vint(file, 0x20);
  append_vint(file, 0x80);
  append_vint(file, 1);
  append_vint(file, 1);
  file.push_back('x');
  append_header(archive, file);

  archive.insert(archive.end(), block.begin(), block.end());
  // process_block requests four bytes of lookahead on unsplit blocks.
  archive.insert(archive.end(), 4, 0);
  return archive;
}

static void drive_blocks(const uint8_t *data, size_t size) {
  struct archive *a = archive_read_new();
  if (!a)
    return;
  archive_read_support_filter_all(a);
  archive_read_support_format_all(a);

  Buffer buffer = {data, size};
  if (archive_read_open(a, &buffer, NULL, reader_callback, NULL) ==
      ARCHIVE_OK) {
    struct archive_entry *entry;
    for (unsigned header = 0; header < 3; ++header) {
      int ret = archive_read_next_header(a, &entry);
      if (ret == ARCHIVE_EOF || ret == ARCHIVE_FATAL)
        break;
      if (ret == ARCHIVE_RETRY)
        continue;

      for (unsigned block = 0; block < 8; ++block) {
        const void *bytes = NULL;
        size_t length = 0;
        la_int64_t offset = 0;
        ret = archive_read_data_block(a, &bytes, &length, &offset);
        if (ret != ARCHIVE_OK)
          break;
      }
      if (ret == ARCHIVE_FATAL)
        break;
    }
  }
  archive_read_free(a);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Exercise table construction, including truncated code-length streams,
  // through the block-output API before replaying the unmodified input.
  std::vector<uint8_t> variant = make_table_stream(data, size);
  drive_blocks(variant.data(), variant.size());

  // The recorded seed remains a raw, unencoded archive. This is also a
  // distinct public data-drain route for that exact archive.
  drive_blocks(data, size);

  struct archive *a = archive_read_new();
  if (!a)
    return 0;
  archive_read_support_filter_all(a);
  archive_read_support_format_all(a);

  Buffer buffer = {data, size};
  if (archive_read_open(a, &buffer, NULL, reader_callback, NULL) ==
      ARCHIVE_OK) {
    std::vector<uint8_t> output(4096);
    struct archive_entry *entry;
    for (unsigned header = 0; header < 8; ++header) {
      int ret = archive_read_next_header(a, &entry);
      if (ret == ARCHIVE_EOF || ret == ARCHIVE_FATAL)
        break;
      if (ret == ARCHIVE_RETRY)
        continue;

      la_ssize_t n = 0;
      for (unsigned read = 0; read < 128; ++read) {
        n = archive_read_data(a, output.data(), output.size());
        if (n <= 0)
          break;
      }
      if (n == ARCHIVE_FATAL)
        break;
    }
  }

  archive_read_free(a);
  return 0;
}