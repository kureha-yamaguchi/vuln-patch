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

static void put16(std::vector<uint8_t> &v, size_t at, uint16_t x) {
  v[at] = static_cast<uint8_t>(x);
  v[at + 1] = static_cast<uint8_t>(x >> 8);
}

static void put32(std::vector<uint8_t> &v, size_t at, uint32_t x) {
  for (unsigned i = 0; i != 4; ++i)
    v[at + i] = static_cast<uint8_t>(x >> (8 * i));
}

static uint16_t get16(const uint8_t *p) {
  return static_cast<uint16_t>(p[0] | (uint16_t(p[1]) << 8));
}

// Construct the checksum required by a RAR4 header; archive parsing and
// validation remain entirely in libarchive.
static uint16_t header_checksum(const std::vector<uint8_t> &v,
                                size_t start, size_t length) {
  uint32_t crc = 0xffffffffU;
  for (size_t i = start + 2; i < start + length; ++i) {
    crc ^= v[i];
    for (unsigned bit = 0; bit != 8; ++bit)
      crc = (crc >> 1) ^ ((crc & 1) ? 0xedb88320U : 0);
  }
  return static_cast<uint16_t>(crc ^ 0xffffffffU);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size < 16 || size > 1024 * 1024)
    return 0;

  // First exercise the RAR4 header parser. The advertised header length and
  // flags retain their full fuzzed ranges, including inconsistent lengths.
  std::vector<uint8_t> rar4 = {'R', 'a', 'r', '!', 0x1a, 0x07, 0x00};
  const size_t main_start = rar4.size();
  rar4.insert(rar4.end(),
              {0, 0, 0x73, 0, 0, 13, 0, 0, 0, 0, 0, 0, 0});
  put16(rar4, main_start, header_checksum(rar4, main_start, 13));

  const uint16_t flags = get16(data) | 0x8000U;
  const uint16_t advertised_size = get16(data + 2);
  const size_t file_start = rar4.size();
  rar4.resize(file_start + 32, 0);
  rar4[file_start + 2] = 0x74;
  put16(rar4, file_start + 3, flags);
  put16(rar4, file_start + 5, advertised_size);
  rar4[file_start + 15] = 3;     // Host OS.
  put32(rar4, file_start + 16,
        uint32_t(data[10]) | (uint32_t(data[11]) << 8) |
        (uint32_t(data[12]) << 16) | (uint32_t(data[13]) << 24));
  rar4[file_start + 24] = 20;    // Unpack version.
  rar4[file_start + 25] = 0x30;  // Stored method.
  put16(rar4, file_start + 26, 1);
  put32(rar4, file_start + 28, 0x20);

  if (flags & 0x0100U)
    rar4.insert(rar4.end(), 8, 0);  // Large-file size fields.
  rar4.push_back('a');
  if (flags & 0x0400U)
    rar4.insert(rar4.end(), 8, 0);  // Salt field.

  // Some inputs supply the entire advertised header; others deliberately
  // leave it truncated. Both preserve the unmodified advertised length.
  if ((data[4] & 1) == 0) {
    while (rar4.size() < file_start + advertised_size)
      rar4.push_back(data[14 + (rar4.size() - file_start) % (size - 14)]);
  }
  if (advertised_size >= 2 &&
      file_start + advertised_size <= rar4.size())
    put16(rar4, file_start,
          header_checksum(rar4, file_start, advertised_size));

  rar4.insert(rar4.end(), data, data + size);

  struct archive *rar_reader = archive_read_new();
  archive_read_support_filter_all(rar_reader);
  archive_read_support_format_rar(rar_reader);
  Buffer rar_buffer = {rar4.data(), rar4.size()};
  if (archive_read_open(rar_reader, &rar_buffer, NULL, reader_callback,
                        NULL) == ARCHIVE_OK) {
    struct archive_entry *entry;
    for (unsigned i = 0; i < 12; ++i) {
      int r = archive_read_next_header(rar_reader, &entry);
      if (r != ARCHIVE_OK && r != ARCHIVE_WARN)
        break;
    }
  }
  archive_read_free(rar_reader);

  // Preserve the reference target's unmodified bytes-to-API mapping for the
  // recorded seed, after the distinct RAR4 route has run.
  struct archive *a = archive_read_new();
  archive_read_support_filter_all(a);
  archive_read_support_format_all(a);
  Buffer original = {data, size};
  archive_read_open(a, &original, NULL, reader_callback, NULL);

  std::vector<uint8_t> output(4096, 0);
  struct archive_entry *entry;
  while (archive_read_next_header(a, &entry) == ARCHIVE_OK) {
    la_ssize_t r;
    while ((r = archive_read_data(a, output.data(), output.size())) > 0) {
    }
    if (r == ARCHIVE_FATAL)
      break;
  }

  archive_read_free(a);
  return 0;
}