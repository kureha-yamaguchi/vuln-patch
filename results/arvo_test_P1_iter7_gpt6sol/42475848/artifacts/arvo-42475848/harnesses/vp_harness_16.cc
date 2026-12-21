#include <stddef.h>
#include <stdint.h>
#include <vector>
#include "archive.h"

#include <unistd.h>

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

static uint32_t framing_crc32(const uint8_t *p, size_t n) {
  uint32_t crc = 0xffffffffU;
  for (size_t i = 0; i < n; ++i) {
    crc ^= p[i];
    for (unsigned bit = 0; bit < 8; ++bit)
      crc = (crc >> 1) ^ ((crc & 1) ? 0xedb88320U : 0);
  }
  return ~crc;
}

static void put32(std::vector<uint8_t> &v, uint32_t value) {
  for (unsigned i = 0; i < 4; ++i)
    v.push_back(static_cast<uint8_t>(value >> (8 * i)));
}

static void put64(std::vector<uint8_t> &v, uint64_t value) {
  for (unsigned i = 0; i < 8; ++i)
    v.push_back(static_cast<uint8_t>(value >> (8 * i)));
}

static uint64_t read64(const uint8_t *p) {
  uint64_t value = 0;
  for (unsigned i = 0; i < 8; ++i)
    value |= uint64_t(p[i]) << (8 * i);
  return value;
}

static uint32_t read32(const uint8_t *p) {
  uint32_t value = 0;
  for (unsigned i = 0; i < 4; ++i)
    value |= uint32_t(p[i]) << (8 * i);
  return value;
}

static void put7z_uint(std::vector<uint8_t> &v, uint64_t value) {
  for (unsigned extra = 0; extra < 8; ++extra) {
    if (value >= (uint64_t(1) << (7 + 7 * extra)))
      continue;
    const uint8_t prefix =
        extra ? static_cast<uint8_t>(0xffU << (8 - extra)) : 0;
    v.push_back(static_cast<uint8_t>(
        prefix | (value >> (8 * extra))));
    for (unsigned i = 0; i < extra; ++i)
      v.push_back(static_cast<uint8_t>(value >> (8 * i)));
    return;
  }
  v.push_back(0xff);
  put64(v, value);
}

static std::vector<uint8_t> make_7zip(const uint8_t *data, size_t size) {
  const uint8_t controls = data[7];
  const size_t payload_size = size < 16384 ? size : 16384;

  // The normal path makes a valid LZMA2 stream with an uncompressed chunk.
  // The alternate path lets mutations supply the LZMA2 stream directly.
  std::vector<uint8_t> packed;
  if (controls & 0x10) {
    packed.insert(packed.end(), data, data + payload_size);
  } else {
    packed.push_back(0x01);  // LZMA2 uncompressed chunk, reset dictionary.
    const uint16_t length_minus_one =
        static_cast<uint16_t>(payload_size - 1);
    packed.push_back(static_cast<uint8_t>(length_minus_one >> 8));
    packed.push_back(static_cast<uint8_t>(length_minus_one));
    packed.insert(packed.end(), data, data + payload_size);
    packed.push_back(0x00);  // End of LZMA2 stream.
  }

  // Mutations can substitute unrestricted encoded stream sizes. The seed's
  // zero control byte instead supplies consistent framing for its first run.
  const uint64_t declared_pack_size =
      (controls & 0x01) ? read64(data + 16) : packed.size();
  const uint64_t declared_unpack_size =
      (controls & 0x02) ? read64(data + 8) : payload_size;
  const uint32_t file_crc =
      (controls & 0x08) ? framing_crc32(data, payload_size)
                        : read32(data);

  std::vector<uint8_t> header;
  header.push_back(0x01);  // Header.
  header.push_back(0x04);  // MainStreamsInfo.

  header.push_back(0x06);  // PackInfo.
  put7z_uint(header, 0);   // Pack position.
  put7z_uint(header, 1);   // One pack stream.
  header.push_back(0x09);  // Size.
  put7z_uint(header, declared_pack_size);
  header.push_back(0x00);  // End PackInfo.

  header.push_back(0x07);  // UnpackInfo.
  header.push_back(0x0b);  // Folder.
  put7z_uint(header, 1);
  header.push_back(0x00);  // Folder data is inline.
  put7z_uint(header, 1);   // One coder.
  header.push_back(0x21);  // One-byte method ID, with properties.
  header.push_back(0x21);  // LZMA2 method ID.
  put7z_uint(header, 1);
  header.push_back(0x00);  // 4 KiB LZMA2 dictionary.
  header.push_back(0x0c);  // CodersUnpackSize.
  put7z_uint(header, declared_unpack_size);
  header.push_back(0x00);  // End UnpackInfo.

  header.push_back(0x08);  // SubStreamsInfo.
  header.push_back(0x0a);  // CRC.
  header.push_back(0x01);  // The sole file has a CRC.
  put32(header, file_crc);
  header.push_back(0x00);  // End SubStreamsInfo.
  header.push_back(0x00);  // End MainStreamsInfo.

  header.push_back(0x05);  // FilesInfo.
  put7z_uint(header, 1);
  header.push_back(0x11);  // Name.
  put7z_uint(header, 5);
  header.push_back(0x00);  // Name is inline.
  header.push_back('x');
  header.push_back(0x00);  // UTF-16LE "x".
  header.push_back(0x00);
  header.push_back(0x00);  // UTF-16LE terminator.
  header.push_back(0x00);  // End FilesInfo.
  header.push_back(0x00);  // End Header.

  std::vector<uint8_t> start;
  put64(start, packed.size());  // Next header follows the packed stream.
  put64(start, header.size());
  put32(start, framing_crc32(header.data(), header.size()));

  std::vector<uint8_t> image = {
      0x37, 0x7a, 0xbc, 0xaf, 0x27, 0x1c, 0x00, 0x04};
  put32(image, framing_crc32(start.data(), start.size()));
  image.insert(image.end(), start.begin(), start.end());
  image.insert(image.end(), packed.begin(), packed.end());
  image.insert(image.end(), header.begin(), header.end());
  return image;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size >= 24) {
    // Exercise the separate 7-Zip data and file-CRC route before replaying
    // the original input. Framing CRCs are valid even when fuzzed file sizes
    // or the stored file CRC disagree with the decoded stream.
    std::vector<uint8_t> image = make_7zip(data, size);
    struct archive *seven_zip = archive_read_new();
    if (seven_zip) {
      archive_read_support_filter_all(seven_zip);
      archive_read_support_format_all(seven_zip);
      if (archive_read_open_memory(seven_zip, image.data(), image.size()) ==
          ARCHIVE_OK) {
        struct archive_entry *entry;
        if (archive_read_next_header(seven_zip, &entry) == ARCHIVE_OK) {
          for (unsigned i = 0; i < 32; ++i) {
            const void *block = nullptr;
            size_t block_size = 0;
            la_int64_t offset = 0;
            if (archive_read_data_block(seven_zip, &block, &block_size,
                                        &offset) != ARCHIVE_OK ||
                block_size == 0)
              break;
          }
        }
      }
      archive_read_free(seven_zip);
    }
  }

  // Preserve the reference harness's exact mapping: the complete original
  // (data, size) pair is supplied by its one-shot read callback.
  ssize_t r;
  struct archive *a = archive_read_new();
  if (!a)
    return 0;

  archive_read_support_filter_all(a);
  archive_read_support_format_all(a);

  Buffer buffer = {data, size};
  archive_read_open(a, &buffer, NULL, reader_callback, NULL);

  std::vector<uint8_t> data_buffer(getpagesize(), 0);
  struct archive_entry *entry;
  while (archive_read_next_header(a, &entry) == ARCHIVE_OK) {
    while ((r = archive_read_data(a, data_buffer.data(),
                                  data_buffer.size())) > 0)
      ;
    if (r == ARCHIVE_FATAL)
      break;
  }

  archive_read_free(a);
  return 0;
}