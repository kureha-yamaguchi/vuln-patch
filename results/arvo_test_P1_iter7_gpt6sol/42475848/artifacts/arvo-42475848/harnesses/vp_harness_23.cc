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

static uint32_t read32(const uint8_t *p) {
  return uint32_t(p[0]) | (uint32_t(p[1]) << 8) |
         (uint32_t(p[2]) << 16) | (uint32_t(p[3]) << 24);
}

static void put16(std::vector<uint8_t> &v, uint16_t n) {
  v.push_back(uint8_t(n));
  v.push_back(uint8_t(n >> 8));
}

static void put32(std::vector<uint8_t> &v, uint32_t n) {
  put16(v, uint16_t(n));
  put16(v, uint16_t(n >> 16));
}

static std::vector<uint8_t> make_zip(const uint8_t *data, size_t size,
                                     bool fuzz_declared_sizes) {
  const uint16_t method = fuzz_declared_sizes && (data[0] & 1) ? 8 : 0;
  const uint32_t crc = fuzz_declared_sizes ? read32(data + 13)
                                            : read32(data + 1);
  const uint32_t compressed = fuzz_declared_sizes
                                  ? read32(data + 5)
                                  : uint32_t(size);
  const uint32_t uncompressed = fuzz_declared_sizes
                                    ? read32(data + 9)
                                    : uint32_t(size);
  const uint32_t central_compressed = fuzz_declared_sizes
                                          ? read32(data + 17)
                                          : compressed;
  const uint32_t central_uncompressed = fuzz_declared_sizes
                                            ? read32(data + 21)
                                            : uncompressed;

  std::vector<uint8_t> zip;
  zip.reserve(size + 100);

  // Local file header and its data.
  put32(zip, 0x04034b50);
  put16(zip, 20);
  put16(zip, 0);
  put16(zip, method);
  put16(zip, 0);
  put16(zip, 0);
  put32(zip, crc);
  put32(zip, compressed);
  put32(zip, uncompressed);
  put16(zip, 1);
  put16(zip, 0);
  zip.push_back('f');
  zip.insert(zip.end(), data, data + size);

  const uint32_t directory_offset = uint32_t(zip.size());
  put32(zip, 0x02014b50);
  put16(zip, 20);
  put16(zip, 20);
  put16(zip, 0);
  put16(zip, method);
  put16(zip, 0);
  put16(zip, 0);
  put32(zip, fuzz_declared_sizes ? read32(data + 1) : crc);
  put32(zip, central_compressed);
  put32(zip, central_uncompressed);
  put16(zip, 1);
  put16(zip, 0);
  put16(zip, 0);
  put16(zip, 0);
  put16(zip, 0);
  put32(zip, 0);
  put32(zip, 0);
  zip.push_back('f');

  const uint32_t directory_size = uint32_t(zip.size()) - directory_offset;
  put32(zip, 0x06054b50);
  put16(zip, 0);
  put16(zip, 0);
  put16(zip, 1);
  put16(zip, 1);
  put32(zip, directory_size);
  put32(zip, directory_offset);
  put16(zip, 0);
  return zip;
}

static void drain_zip(const std::vector<uint8_t> &zip) {
  struct archive *a = archive_read_new();
  if (!a)
    return;

  archive_read_support_filter_all(a);
  archive_read_support_format_zip(a);
  // Exercise ZIP's explicit filename-conversion option before reading data.
  archive_read_set_format_option(a, "zip", "hdrcharset", "UTF-8");

  Buffer buffer = {zip.data(), zip.size()};
  if (archive_read_open(a, &buffer, NULL, reader_callback, NULL) == ARCHIVE_OK) {
    uint8_t output[4096];
    struct archive_entry *entry;
    for (unsigned headers = 0;
         headers < 2 && archive_read_next_header(a, &entry) == ARCHIVE_OK;
         ++headers) {
      for (unsigned blocks = 0; blocks < 64; ++blocks) {
        if (archive_read_data(a, output, sizeof(output)) <= 0)
          break;
      }
    }
  }
  archive_read_free(a);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size < 25 || size > (1u << 20))
    return 0;

  // First reach ZIP's CRC path with a readable stored payload. Then vary the
  // declared spans and compression method without constraining their fields.
  drain_zip(make_zip(data, size, false));
  drain_zip(make_zip(data, size, true));

  // Preserve the reference target's unmodified bytes-to-API mapping for the
  // recorded archive and its mutations.
  struct archive *a = archive_read_new();
  if (!a)
    return 0;
  archive_read_support_filter_all(a);
  archive_read_support_format_all(a);

  Buffer buffer = {data, size};
  archive_read_open(a, &buffer, NULL, reader_callback, NULL);

  std::vector<uint8_t> output(4096);
  struct archive_entry *entry;
  ssize_t r;
  while (archive_read_next_header(a, &entry) == ARCHIVE_OK) {
    while ((r = archive_read_data(a, output.data(), output.size())) > 0)
      ;
    if (r == ARCHIVE_FATAL)
      break;
  }

  archive_read_free(a);
  return 0;
}