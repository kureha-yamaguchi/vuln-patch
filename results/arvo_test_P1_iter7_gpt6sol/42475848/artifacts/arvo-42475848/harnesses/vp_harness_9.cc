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

static void put16(std::vector<uint8_t> &v, uint16_t x) {
  v.push_back(static_cast<uint8_t>(x));
  v.push_back(static_cast<uint8_t>(x >> 8));
}

static void put32(std::vector<uint8_t> &v, uint32_t x) {
  put16(v, static_cast<uint16_t>(x));
  put16(v, static_cast<uint16_t>(x >> 16));
}

static uint32_t get32(const uint8_t *p) {
  return uint32_t(p[0]) | (uint32_t(p[1]) << 8) |
         (uint32_t(p[2]) << 16) | (uint32_t(p[3]) << 24);
}

struct ZipEntry {
  char name;
  uint16_t method;
  uint32_t crc;
  uint32_t compressed_size;
  uint32_t uncompressed_size;
  uint32_t offset;
};

static void local_header(std::vector<uint8_t> &v, const ZipEntry &e) {
  put32(v, 0x04034b50);
  put16(v, 20);                  // Version needed.
  put16(v, 0);                   // Flags.
  put16(v, e.method);
  put16(v, 0); put16(v, 0);      // Time and date.
  put32(v, e.crc);
  put32(v, e.compressed_size);
  put32(v, e.uncompressed_size);
  put16(v, 1); put16(v, 0);      // Filename and extra lengths.
  v.push_back(static_cast<uint8_t>(e.name));
}

static void central_header(std::vector<uint8_t> &v, const ZipEntry &e) {
  put32(v, 0x02014b50);
  put16(v, 20); put16(v, 20);    // Versions.
  put16(v, 0); put16(v, e.method);
  put16(v, 0); put16(v, 0);
  put32(v, e.crc);
  put32(v, e.compressed_size);
  put32(v, e.uncompressed_size);
  put16(v, 1); put16(v, 0); put16(v, 0);
  put16(v, 0); put16(v, 0);
  put32(v, 0);
  put32(v, e.offset);
  v.push_back(static_cast<uint8_t>(e.name));
}

static std::vector<uint8_t> deflate_stored_blocks(const uint8_t *data,
                                                   size_t size) {
  std::vector<uint8_t> out;
  size_t pos = 0;
  do {
    const size_t n = size - pos < 65535 ? size - pos : 65535;
    out.push_back(pos + n == size ? 1 : 0);  // Final bit, stored-block type.
    put16(out, static_cast<uint16_t>(n));
    put16(out, static_cast<uint16_t>(~n));
    out.insert(out.end(), data + pos, data + pos + n);
    pos += n;
  } while (pos < size);
  return out;
}

static void drain(struct archive *a, unsigned max_entries) {
  uint8_t output[4096];
  struct archive_entry *entry;
  for (unsigned i = 0; i < max_entries &&
                       archive_read_next_header(a, &entry) == ARCHIVE_OK; ++i) {
    la_ssize_t r = 0;
    for (unsigned blocks = 0; blocks < 2048; ++blocks) {
      r = archive_read_data(a, output, sizeof(output));
      if (r <= 0)
        break;
    }
    if (r == ARCHIVE_FATAL)
      break;
  }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size < 14 || size > 262144)
    return 0;

  // The first entry reliably reaches ZIP's data/checksum path. Its method
  // selects stored bytes or a valid deflate stored-block stream.
  const uint16_t first_method = (data[12] & 2) ? 8 : 0;
  std::vector<uint8_t> first_payload =
      first_method == 8 ? deflate_stored_blocks(data, size)
                        : std::vector<uint8_t>(data, data + size);

  // The second entry exposes the complete, unmasked 32-bit declared sizes to
  // ZIP while retaining a structurally valid local/central-directory pair.
  const uint8_t *second_payload = data + 14;
  const size_t second_length = size - 14;
  ZipEntry first = {'a', first_method, get32(data + 8),
                    static_cast<uint32_t>(first_payload.size()),
                    static_cast<uint32_t>(size), 0};
  ZipEntry second = {'b', static_cast<uint16_t>((data[12] & 1) ? 8 : 0),
                     get32(data + 8), get32(data), get32(data + 4), 0};

  std::vector<uint8_t> zip;
  zip.reserve(first_payload.size() + second_length + 256);
  first.offset = static_cast<uint32_t>(zip.size());
  local_header(zip, first);
  zip.insert(zip.end(), first_payload.begin(), first_payload.end());
  second.offset = static_cast<uint32_t>(zip.size());
  local_header(zip, second);
  zip.insert(zip.end(), second_payload, second_payload + second_length);

  const uint32_t directory_offset = static_cast<uint32_t>(zip.size());
  central_header(zip, first);
  central_header(zip, second);
  const uint32_t directory_size =
      static_cast<uint32_t>(zip.size()) - directory_offset;
  put32(zip, 0x06054b50);
  put16(zip, 0); put16(zip, 0);
  put16(zip, 2); put16(zip, 2);
  put32(zip, directory_size);
  put32(zip, directory_offset);
  put16(zip, 0);

  // Exercise the ZIP-specific public setup and drain both candidate entries
  // before replaying the seed through the reference harness's byte mapping.
  struct archive *a = archive_read_new();
  if (a != nullptr) {
    archive_read_support_filter_all(a);
    archive_read_support_format_zip(a);
    Buffer zip_buffer = {zip.data(), zip.size()};
    if (archive_read_open(a, &zip_buffer, NULL, reader_callback, NULL) ==
        ARCHIVE_OK)
      drain(a, 2);
    archive_read_free(a);
  }

  a = archive_read_new();
  if (a != nullptr) {
    archive_read_support_filter_all(a);
    archive_read_support_format_all(a);
    Buffer original_buffer = {data, size};
    if (archive_read_open(a, &original_buffer, NULL, reader_callback, NULL) ==
        ARCHIVE_OK)
      drain(a, 16);
    archive_read_free(a);
  }
  return 0;
}