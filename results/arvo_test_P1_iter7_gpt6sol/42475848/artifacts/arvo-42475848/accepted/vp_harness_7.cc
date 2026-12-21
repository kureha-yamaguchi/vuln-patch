#include <stddef.h>
#include <stdint.h>
#include <vector>
#include "archive.h"

static uint32_t Read32(const uint8_t *p) {
  uint32_t v = 0;
  for (unsigned i = 0; i < 4; ++i)
    v |= uint32_t(p[i]) << (8 * i);
  return v;
}

static uint64_t Read64(const uint8_t *p) {
  uint64_t v = 0;
  for (unsigned i = 0; i < 8; ++i)
    v |= uint64_t(p[i]) << (8 * i);
  return v;
}

static void Put32(std::vector<uint8_t>& out, uint32_t v) {
  for (unsigned i = 0; i < 4; ++i)
    out.push_back(uint8_t(v >> (8 * i)));
}

static void Put64(std::vector<uint8_t>& out, uint64_t v) {
  for (unsigned i = 0; i < 8; ++i)
    out.push_back(uint8_t(v >> (8 * i)));
}

static void Put7zNumber(std::vector<uint8_t>& out, uint64_t v) {
  for (unsigned n = 0; n < 8; ++n) {
    if (v < (uint64_t(1) << (7 * (n + 1)))) {
      out.push_back(uint8_t((0xffu << (8 - n)) | (v >> (8 * n))));
      for (unsigned i = 0; i < n; ++i)
        out.push_back(uint8_t(v >> (8 * i)));
      return;
    }
  }
  out.push_back(0xff);
  Put64(out, v);
}

// Used only to construct the two required 7-Zip framing checksums.
static uint32_t FramingCRC(const uint8_t *p, size_t size) {
  uint32_t crc = 0xffffffffu;
  for (size_t i = 0; i < size; ++i) {
    crc ^= p[i];
    for (unsigned bit = 0; bit < 8; ++bit)
      crc = (crc >> 1) ^ ((crc & 1) ? 0xedb88320u : 0);
  }
  return ~crc;
}

static std::vector<uint8_t> Make7z(const uint8_t *data, size_t size) {
  const uint8_t *payload = data + 16;
  const size_t payload_size = size - 16;
  const uint8_t mode = data[0];

  std::vector<uint8_t> packed;
  if (mode & 8) {
    // Let mutations supply the LZMA2 stream itself.
    packed.insert(packed.end(), payload, payload + payload_size);
  } else {
    // A valid LZMA2 stream of uncompressed chunks makes the seed reach the
    // file-data path while keeping its chunk contents mutation-controlled.
    size_t pos = 0;
    while (pos < payload_size) {
      const size_t count =
          payload_size - pos < 65536 ? payload_size - pos : 65536;
      const uint16_t encoded = uint16_t(count - 1);
      packed.push_back(pos == 0 ? 0x01 : 0x02);
      packed.push_back(uint8_t(encoded >> 8));
      packed.push_back(uint8_t(encoded));
      packed.insert(packed.end(), payload + pos, payload + pos + count);
      pos += count;
    }
    packed.push_back(0x00);
  }

  // Mutation-selected modes expose the full, unbounded encoded size fields;
  // the seed uses the lengths of the stream constructed above.
  const uint64_t unpacked_size =
      (mode & 1) ? Read64(data + 1) : uint64_t(payload_size);
  const uint64_t packed_size =
      (mode & 4) ? Read64(data + 8) : uint64_t(packed.size());
  const uint32_t file_crc = Read32(data + 4);

  std::vector<uint8_t> header;
  header.push_back(0x01);  // Header
  header.push_back(0x04);  // MainStreamsInfo
  header.push_back(0x06);  // PackInfo
  Put7zNumber(header, 0);  // PackPos
  Put7zNumber(header, 1);  // NumPackStreams
  header.push_back(0x09);  // Size
  Put7zNumber(header, packed_size);
  header.push_back(0x00);  // End PackInfo

  header.push_back(0x07);  // UnpackInfo
  header.push_back(0x0b);  // Folder
  Put7zNumber(header, 1);  // One folder
  header.push_back(0x00);  // Folders are inline
  Put7zNumber(header, 1);  // One coder
  header.push_back(0x21);  // One-byte coder ID, with properties
  header.push_back(0x21);  // LZMA2
  Put7zNumber(header, 1);  // Property length
  header.push_back(0x00);  // 4 KiB dictionary
  header.push_back(0x0c);  // CodersUnpackSize
  Put7zNumber(header, unpacked_size);
  header.push_back(0x0a);  // Folder CRC
  header.push_back(0x01);  // Defined
  Put32(header, file_crc);
  header.push_back(0x00);  // End UnpackInfo

  header.push_back(0x08);  // SubStreamsInfo: default single substream
  header.push_back(0x00);
  header.push_back(0x00);  // End MainStreamsInfo

  header.push_back(0x05);  // FilesInfo
  Put7zNumber(header, 1);
  header.push_back(0x11);  // Name
  Put7zNumber(header, 5);
  header.push_back(0x00);  // Inline name
  header.push_back('f');
  header.push_back(0x00);
  header.push_back(0x00);
  header.push_back(0x00);
  header.push_back(0x00);  // End FilesInfo
  header.push_back(0x00);  // End Header

  std::vector<uint8_t> start;
  Put64(start, packed.size());  // NextHeaderOffset, after packed bytes
  Put64(start, header.size());
  Put32(start, FramingCRC(header.data(), header.size()));

  std::vector<uint8_t> result = {
      0x37, 0x7a, 0xbc, 0xaf, 0x27, 0x1c, 0x00, 0x04};
  Put32(result, FramingCRC(start.data(), start.size()));
  result.insert(result.end(), start.begin(), start.end());
  result.insert(result.end(), packed.begin(), packed.end());
  result.insert(result.end(), header.begin(), header.end());
  return result;
}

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

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size < 17 || size > (1u << 20))
    return 0;

  // Exercise 7-Zip's compressed-file checksum path before replaying the
  // original bytes through the reference harness's callback mapping.
  std::vector<uint8_t> seven_zip = Make7z(data, size);
  struct archive *a = archive_read_new();
  if (a) {
    archive_read_support_filter_all(a);
    archive_read_support_format_all(a);
    if (archive_read_open_memory(a, seven_zip.data(), seven_zip.size()) ==
        ARCHIVE_OK) {
      struct archive_entry *entry;
      if (archive_read_next_header(a, &entry) == ARCHIVE_OK) {
        for (unsigned i = 0; i < 128; ++i) {
          const void *block = nullptr;
          size_t block_size = 0;
          la_int64_t offset = 0;
          if (archive_read_data_block(a, &block, &block_size, &offset) !=
              ARCHIVE_OK)
            break;
        }
      }
    }
    archive_read_free(a);
  }

  a = archive_read_new();
  if (!a)
    return 0;
  archive_read_support_filter_all(a);
  archive_read_support_format_all(a);

  Buffer buffer = {data, size};
  archive_read_open(a, &buffer, NULL, reader_callback, NULL);

  std::vector<uint8_t> data_buffer(4096, 0);
  struct archive_entry *entry;
  for (unsigned headers = 0;
       headers < 16 && archive_read_next_header(a, &entry) == ARCHIVE_OK;
       ++headers) {
    ssize_t r = 0;
    for (unsigned reads = 0; reads < 1024; ++reads) {
      r = archive_read_data(a, data_buffer.data(), data_buffer.size());
      if (r <= 0)
        break;
    }
    if (r == ARCHIVE_FATAL)
      break;
  }

  archive_read_free(a);
  return 0;
}