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

// CRCs for the constructed 7-Zip container's framing, not for checking
// libarchive's decoded output.
static uint32_t framing_crc(const uint8_t *p, size_t n) {
  uint32_t crc = 0xffffffffU;
  for (size_t i = 0; i < n; ++i) {
    crc ^= p[i];
    for (unsigned bit = 0; bit < 8; ++bit)
      crc = (crc >> 1) ^ ((crc & 1U) ? 0xedb88320U : 0U);
  }
  return ~crc;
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
  for (unsigned n = 0; n < 8; ++n) {
    if (x < (uint64_t{1} << (7 * (n + 1)))) {
      const unsigned prefix = n ? (0xffU << (8 - n)) & 0xffU : 0;
      v.push_back(static_cast<uint8_t>(
          prefix | ((x >> (8 * n)) & (0x7fU >> n))));
      for (unsigned i = 0; i < n; ++i)
        v.push_back(static_cast<uint8_t>(x >> (8 * i)));
      return;
    }
  }
  v.push_back(0xff);
  put64(v, x);
}

static std::vector<uint8_t> make_7zip(const uint8_t *data, size_t size) {
  const unsigned mode = size > 2 ? data[2] & 3U : 2U;
  const uint64_t unpack_size =
      mode == 2 ? size
                : static_cast<uint64_t>(data[0]) |
                      (static_cast<uint64_t>(data[1]) << 8);

  std::vector<uint8_t> packed;
  if (mode == 0 || mode == 3) {
    // These modes let mutations control the LZMA2 stream itself.
    packed.assign(data, data + size);
  } else {
    // A valid LZMA2 uncompressed-chunk stream gives the PoC bytes a
    // dependable route through 7-Zip data decoding and file CRC handling.
    for (size_t pos = 0; pos < size;) {
      const size_t count = size - pos < 65536 ? size - pos : 65536;
      const unsigned length_minus_one = static_cast<unsigned>(count - 1);
      packed.push_back(pos == 0 ? 0x01 : 0x02);
      packed.push_back(static_cast<uint8_t>(length_minus_one >> 8));
      packed.push_back(static_cast<uint8_t>(length_minus_one));
      packed.insert(packed.end(), data + pos, data + pos + count);
      pos += count;
    }
    packed.push_back(0x00);
  }

  uint64_t declared_pack_size = packed.size();
  if (mode == 1 && size > 9)
    declared_pack_size =
        static_cast<uint64_t>(data[8]) |
        (static_cast<uint64_t>(data[9]) << 8);

  uint32_t file_crc = 0;
  for (unsigned i = 0; i < 4 && i + 4 < size; ++i)
    file_crc |= static_cast<uint32_t>(data[i + 4]) << (8 * i);

  std::vector<uint8_t> header;
  header.push_back(0x01);  // Header
  header.push_back(0x04);  // MainStreamsInfo
  header.push_back(0x06);  // PackInfo
  put7z_number(header, 0);  // PackPos
  put7z_number(header, 1);  // NumPackStreams
  header.push_back(0x09);  // Size
  put7z_number(header, declared_pack_size);
  header.push_back(0x00);  // End PackInfo

  header.push_back(0x07);  // UnPackInfo
  header.push_back(0x0b);  // Folder
  put7z_number(header, 1);  // NumFolders
  header.push_back(0x00);  // Folders are inline
  put7z_number(header, 1);  // One coder
  header.push_back(0x21);  // One-byte coder ID, with properties
  header.push_back(0x21);  // LZMA2
  put7z_number(header, 1);  // Property length
  header.push_back(mode == 3 && size > 10 ? data[10] : 0x00);
  header.push_back(0x0c);  // CodersUnPackSize
  put7z_number(header, unpack_size);
  header.push_back(0x0a);  // Folder CRC
  header.push_back(0x01);  // CRC is defined
  put32(header, file_crc);
  header.push_back(0x00);  // End UnPackInfo

  header.push_back(0x08);  // SubStreamsInfo
  header.push_back(0x00);  // End SubStreamsInfo
  header.push_back(0x00);  // End MainStreamsInfo
  header.push_back(0x05);  // FilesInfo
  put7z_number(header, 1);  // One file
  header.push_back(0x11);  // Name
  put7z_number(header, 5);  // External flag plus UTF-16LE "a\0"
  header.push_back(0x00);
  header.push_back('a');
  header.push_back(0x00);
  header.push_back(0x00);
  header.push_back(0x00);
  header.push_back(0x00);  // End FilesInfo
  header.push_back(0x00);  // End Header

  std::vector<uint8_t> start;
  put64(start, packed.size());  // NextHeaderOffset
  put64(start, header.size());
  put32(start, framing_crc(header.data(), header.size()));

  std::vector<uint8_t> archive_bytes = {
      0x37, 0x7a, 0xbc, 0xaf, 0x27, 0x1c, 0x00, 0x04};
  put32(archive_bytes, framing_crc(start.data(), start.size()));
  archive_bytes.insert(archive_bytes.end(), start.begin(), start.end());
  archive_bytes.insert(archive_bytes.end(), packed.begin(), packed.end());
  archive_bytes.insert(archive_bytes.end(), header.begin(), header.end());
  return archive_bytes;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Exercise the distinct 7-Zip format entry point and its block-oriented
  // data path before the original PoC can reach the known RAR5 crash.
  if (size >= 2 && size <= 131072) {
    std::vector<uint8_t> container = make_7zip(data, size);
    struct archive *seven_zip = archive_read_new();
    if (seven_zip) {
      archive_read_support_filter_all(seven_zip);
      archive_read_support_format_7zip(seven_zip);
      if (archive_read_open_memory(seven_zip, container.data(),
                                   container.size()) == ARCHIVE_OK) {
        struct archive_entry *entry;
        for (unsigned file = 0; file < 2 &&
                                archive_read_next_header(seven_zip, &entry) ==
                                    ARCHIVE_OK;
             ++file) {
          for (unsigned block = 0; block < 128; ++block) {
            const void *buffer = nullptr;
            size_t length = 0;
            la_int64_t offset = 0;
            if (archive_read_data_block(seven_zip, &buffer, &length,
                                        &offset) != ARCHIVE_OK)
              break;
          }
        }
      }
      archive_read_free(seven_zip);
    }
  }

  // Preserve the reference harness's exact mapping of the original input:
  // the complete, unmodified (data, size) is supplied by its read callback.
  struct archive *a = archive_read_new();
  archive_read_support_filter_all(a);
  archive_read_support_format_all(a);

  Buffer buffer = {data, size};
  archive_read_open(a, &buffer, NULL, reader_callback, NULL);

  std::vector<uint8_t> data_buffer(getpagesize(), 0);
  struct archive_entry *entry;
  while (archive_read_next_header(a, &entry) == ARCHIVE_OK) {
    ssize_t r;
    while ((r = archive_read_data(a, data_buffer.data(),
                                  data_buffer.size())) > 0)
      ;
    if (r == ARCHIVE_FATAL)
      break;
  }

  archive_read_free(a);
  return 0;
}