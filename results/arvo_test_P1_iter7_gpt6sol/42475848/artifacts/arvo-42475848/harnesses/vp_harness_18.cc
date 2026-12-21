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

static void append_u16(std::vector<uint8_t> &out, uint16_t value) {
  out.push_back(static_cast<uint8_t>(value));
  out.push_back(static_cast<uint8_t>(value >> 8));
}

static void append_u32(std::vector<uint8_t> &out, uint32_t value) {
  append_u16(out, static_cast<uint16_t>(value));
  append_u16(out, static_cast<uint16_t>(value >> 16));
}

// Generate the checksum required by a RAR4 header. The archive itself is
// always parsed by libarchive; this routine only constructs test input.
static void set_header_crc(std::vector<uint8_t> &header,
                           size_t declared_size) {
  static uint32_t table[256];
  static bool initialized = false;
  if (!initialized) {
    for (uint32_t i = 0; i < 256; ++i) {
      uint32_t value = i;
      for (unsigned bit = 0; bit < 8; ++bit)
        value = (value >> 1) ^ ((value & 1) ? 0xedb88320U : 0);
      table[i] = value;
    }
    initialized = true;
  }

  size_t end = declared_size < header.size() ? declared_size : header.size();
  uint32_t crc = 0xffffffffU;
  for (size_t i = 2; i < end; ++i)
    crc = table[(crc ^ header[i]) & 0xff] ^ (crc >> 8);
  crc ^= 0xffffffffU;
  header[0] = static_cast<uint8_t>(crc);
  header[1] = static_cast<uint8_t>(crc >> 8);
}

static std::vector<uint8_t> file_header(uint16_t declared_size,
                                        uint16_t flags, uint16_t name_size,
                                        const uint8_t *data, size_t size) {
  std::vector<uint8_t> header;
  header.reserve(declared_size > 48 ? declared_size : 48);

  append_u16(header, 0);              // HEAD_CRC
  header.push_back(0x74);             // RAR4 file header
  append_u16(header, flags);          // HEAD_FLAGS: preserve all fuzzed bits
  append_u16(header, declared_size);  // HEAD_SIZE: preserve all fuzzed bits
  append_u32(header, 0);              // Packed size: empty stored file
  append_u32(header, 0);              // Unpacked size
  header.push_back(2);                // Host OS
  append_u32(header, 0);              // File CRC
  append_u32(header, 0);              // Modification time
  header.push_back(20);               // Unpacking version
  header.push_back(0x30);             // Stored method
  append_u16(header, name_size);      // Preserve the fuzzed name length
  append_u32(header, 0x20);           // File attributes

  if (flags & 0x0100) {               // LARGE: high packed/unpacked sizes
    append_u32(header, 0);
    append_u32(header, 0);
  }

  header.push_back('f');
  const size_t target =
      declared_size > header.size() ? declared_size : header.size();
  for (size_t i = header.size(); i < target; ++i) {
    const size_t payload_size = size > 6 ? size - 6 : 0;
    header.push_back(payload_size
                         ? data[6 + (i - header.size()) % payload_size]
                         : 0);
  }

  set_header_crc(header, declared_size);
  return header;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size < 6 || size > (1U << 20))
    return 0;

  const uint16_t head_size =
      static_cast<uint16_t>(data[0] | (uint16_t(data[1]) << 8));
  const uint16_t flags =
      static_cast<uint16_t>(data[2] | (uint16_t(data[3]) << 8));
  const uint16_t name_size =
      static_cast<uint16_t>(data[4] | (uint16_t(data[5]) << 8));

  // Enter the RAR4 header parser before replaying the unmodified seed.
  std::vector<uint8_t> rar4 = {
      0x52, 0x61, 0x72, 0x21, 0x1a, 0x07, 0x00
  };
  std::vector<uint8_t> main_header = {
      0, 0, 0x73, 0, 0, 13, 0, 0, 0, 0, 0, 0, 0
  };
  set_header_crc(main_header, main_header.size());
  rar4.insert(rar4.end(), main_header.begin(), main_header.end());

  // A valid preceding entry makes successive next_header calls exercise the
  // transition into the fuzz-controlled RAR4 file header.
  std::vector<uint8_t> first = file_header(33, 0, 1, data, size);
  rar4.insert(rar4.end(), first.begin(), first.end());

  std::vector<uint8_t> varied =
      file_header(head_size, flags, name_size, data, size);
  rar4.insert(rar4.end(), varied.begin(), varied.end());

  struct archive *a = archive_read_new();
  if (a != nullptr) {
    archive_read_support_filter_all(a);
    archive_read_support_format_all(a);
    Buffer buffer = {rar4.data(), rar4.size()};
    if (archive_read_open(a, &buffer, NULL, reader_callback, NULL) ==
        ARCHIVE_OK) {
      struct archive_entry *entry;
      for (unsigned i = 0; i < 4; ++i) {
        if (archive_read_next_header(a, &entry) != ARCHIVE_OK)
          break;
      }
    }
    archive_read_free(a);
  }

  // Retain the reference harness's exact byte-to-reader mapping for the
  // recorded RAR5 seed, after the distinct RAR4 route has run.
  a = archive_read_new();
  if (a != nullptr) {
    archive_read_support_filter_all(a);
    archive_read_support_format_all(a);
    Buffer buffer = {data, size};
    if (archive_read_open(a, &buffer, NULL, reader_callback, NULL) ==
        ARCHIVE_OK) {
      std::vector<uint8_t> output(4096);
      struct archive_entry *entry;
      for (unsigned entries = 0; entries < 16 &&
           archive_read_next_header(a, &entry) == ARCHIVE_OK; ++entries) {
        la_ssize_t result = 0;
        for (unsigned reads = 0; reads < 2048; ++reads) {
          result = archive_read_data(a, output.data(), output.size());
          if (result <= 0)
            break;
        }
        if (result == ARCHIVE_FATAL)
          break;
      }
    }
    archive_read_free(a);
  }
  return 0;
}