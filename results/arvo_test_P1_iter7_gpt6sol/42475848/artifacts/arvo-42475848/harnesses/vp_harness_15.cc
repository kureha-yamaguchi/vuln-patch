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
  ssize_t len = static_cast<ssize_t>(buffer->len);
  buffer->len = 0;
  return len;
}

// CRCs used only to construct valid 7-Zip framing.
static uint32_t framing_crc(const uint8_t *p, size_t len) {
  static uint32_t table[256];
  static bool initialized = false;
  if (!initialized) {
    for (unsigned i = 0; i < 256; ++i) {
      uint32_t c = i;
      for (unsigned j = 0; j < 8; ++j)
        c = (c >> 1) ^ ((c & 1) ? 0xedb88320u : 0);
      table[i] = c;
    }
    initialized = true;
  }

  uint32_t c = 0xffffffffu;
  for (size_t i = 0; i < len; ++i)
    c = table[(c ^ p[i]) & 255] ^ (c >> 8);
  return c ^ 0xffffffffu;
}

static uint32_t read32(const uint8_t *p) {
  return uint32_t(p[0]) | (uint32_t(p[1]) << 8) |
         (uint32_t(p[2]) << 16) | (uint32_t(p[3]) << 24);
}

static uint64_t read64(const uint8_t *p) {
  uint64_t v = 0;
  for (unsigned i = 0; i < 8; ++i)
    v |= uint64_t(p[i]) << (8 * i);
  return v;
}

static void put32(std::vector<uint8_t> &v, uint32_t x) {
  for (unsigned i = 0; i < 4; ++i)
    v.push_back(static_cast<uint8_t>(x >> (8 * i)));
}

static void put64(std::vector<uint8_t> &v, uint64_t x) {
  for (unsigned i = 0; i < 8; ++i)
    v.push_back(static_cast<uint8_t>(x >> (8 * i)));
}

static void put7z_number(std::vector<uint8_t> &v, uint64_t x) {
  unsigned n = 0;
  while (n < 8 && x >= (uint64_t(1) << (7 + 7 * n)))
    ++n;
  if (n == 8) {
    v.push_back(0xff);
  } else {
    v.push_back(static_cast<uint8_t>(
        ((0xffu << (8 - n)) & 0xffu) | (x >> (8 * n))));
  }
  for (unsigned i = 0; i < n; ++i)
    v.push_back(static_cast<uint8_t>(x >> (8 * i)));
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // One raw DEFLATE stored block can hold at most 65535 payload bytes.
  if (size < 32 || size > 32 + 65535)
    return 0;

  const uint8_t *payload = data + 32;
  const size_t payload_size = size - 32;
  const bool raw_deflate = (data[0] & 4) != 0;
  const bool raw_sizes = (data[0] & 5) != 0;

  std::vector<uint8_t> packed;
  if (raw_deflate) {
    // Permit mutations to supply an arbitrary compressed DEFLATE stream.
    packed.insert(packed.end(), payload, payload + payload_size);
  } else {
    // A valid raw-DEFLATE stored block keeps the PoC's bytes as file content.
    packed.push_back(0x01);
    const uint16_t n = static_cast<uint16_t>(payload_size);
    packed.push_back(static_cast<uint8_t>(n));
    packed.push_back(static_cast<uint8_t>(n >> 8));
    packed.push_back(static_cast<uint8_t>(~n));
    packed.push_back(static_cast<uint8_t>((~n) >> 8));
    packed.insert(packed.end(), payload, payload + payload_size);
  }

  // In the default mode framing is valid. Other modes expose the full
  // fuzz-controlled 64-bit stream sizes without limiting them to allocation
  // sizes or to the amount of input available.
  const uint64_t unpack_size =
      raw_sizes ? read64(data + 16) : uint64_t(payload_size);
  const uint64_t pack_size =
      raw_sizes ? read64(data + 24) : uint64_t(packed.size());
  const uint32_t file_crc = read32(data + 12);

  std::vector<uint8_t> header;
  header.push_back(0x01);  // Header
  header.push_back(0x04);  // MainStreamsInfo

  header.push_back(0x06);  // PackInfo
  put7z_number(header, 0);  // Pack position
  put7z_number(header, 1);  // One packed stream
  header.push_back(0x09);   // Size
  put7z_number(header, pack_size);
  header.push_back(0x0a);  // CRC
  header.push_back(1);     // Defined
  put32(header, framing_crc(packed.data(), packed.size()));
  header.push_back(0);     // End PackInfo

  header.push_back(0x07);  // UnpackInfo
  header.push_back(0x0b);  // Folder
  put7z_number(header, 1);  // One folder
  header.push_back(0);      // Not external
  put7z_number(header, 1);  // One coder
  header.push_back(0x03);   // Three-byte method ID, no properties
  header.push_back(0x04);
  header.push_back(0x01);
  header.push_back(0x08);   // 7-Zip DEFLATE method
  header.push_back(0x0c);   // CodersUnpackSize
  put7z_number(header, unpack_size);
  header.push_back(0x0a);  // CRC for the decoded file
  header.push_back(1);     // Defined
  put32(header, file_crc);
  header.push_back(0);     // End UnpackInfo

  header.push_back(0x08);  // SubStreamsInfo
  header.push_back(0);     // End SubStreamsInfo
  header.push_back(0);     // End MainStreamsInfo

  header.push_back(0x05);  // FilesInfo
  put7z_number(header, 1);  // One file
  header.push_back(0x11);   // Name
  put7z_number(header, 5);  // External flag plus UTF-16LE "x\0"
  header.push_back(0);
  header.push_back('x');
  header.push_back(0);
  header.push_back(0);
  header.push_back(0);
  header.push_back(0);      // End FilesInfo
  header.push_back(0);      // End Header

  std::vector<uint8_t> archive_bytes = {
      0x37, 0x7a, 0xbc, 0xaf, 0x27, 0x1c, 0x00, 0x04};
  std::vector<uint8_t> start_header;
  put64(start_header, packed.size());
  put64(start_header, header.size());
  put32(start_header, framing_crc(header.data(), header.size()));
  put32(archive_bytes, framing_crc(start_header.data(), start_header.size()));
  archive_bytes.insert(archive_bytes.end(), start_header.begin(),
                       start_header.end());
  archive_bytes.insert(archive_bytes.end(), packed.begin(), packed.end());
  archive_bytes.insert(archive_bytes.end(), header.begin(), header.end());

  // Exercise the 7-Zip data and checksum path before replaying the original
  // bytes through the reference harness's unchanged reader mapping.
  struct archive *seven = archive_read_new();
  if (seven != nullptr) {
    archive_read_support_filter_all(seven);
    archive_read_support_format_7zip(seven);
    if (archive_read_open_memory(seven, archive_bytes.data(),
                                 archive_bytes.size()) == ARCHIVE_OK) {
      struct archive_entry *entry;
      if (archive_read_next_header(seven, &entry) == ARCHIVE_OK) {
        for (unsigned i = 0; i < 128; ++i) {
          const void *block = nullptr;
          size_t block_size = 0;
          la_int64_t offset = 0;
          if (archive_read_data_block(seven, &block, &block_size, &offset)
              != ARCHIVE_OK)
            break;
        }
      }
    }
    archive_read_free(seven);
  }

  struct archive *a = archive_read_new();
  if (a == nullptr)
    return 0;
  archive_read_support_filter_all(a);
  archive_read_support_format_all(a);

  Buffer buffer = {data, size};
  archive_read_open(a, &buffer, NULL, reader_callback, NULL);

  std::vector<uint8_t> data_buffer(4096, 0);
  struct archive_entry *entry;
  for (unsigned headers = 0;
       headers < 4 && archive_read_next_header(a, &entry) == ARCHIVE_OK;
       ++headers) {
    la_ssize_t r = 0;
    for (unsigned reads = 0; reads < 128; ++reads) {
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