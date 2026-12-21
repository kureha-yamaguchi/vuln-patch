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

// Compute checksums for the RAR4 headers constructed below.
static uint32_t header_crc32(const uint8_t *p, size_t len) {
  static const std::vector<uint32_t> table = [] {
    std::vector<uint32_t> t(256);
    for (unsigned i = 0; i < 256; ++i) {
      uint32_t c = i;
      for (unsigned j = 0; j < 8; ++j)
        c = (c >> 1) ^ ((c & 1) ? 0xedb88320U : 0);
      t[i] = c;
    }
    return t;
  }();

  uint32_t crc = 0xffffffffU;
  for (size_t i = 0; i < len; ++i)
    crc = table[(crc ^ p[i]) & 0xff] ^ (crc >> 8);
  return crc ^ 0xffffffffU;
}

static void put16(uint8_t *p, uint16_t value) {
  p[0] = static_cast<uint8_t>(value);
  p[1] = static_cast<uint8_t>(value >> 8);
}

static void checksum_header(uint8_t *p, size_t header_size) {
  uint16_t crc =
      static_cast<uint16_t>(header_crc32(p + 2, header_size - 2));
  put16(p, crc);
}

static void probe_rar4(const uint8_t *data, size_t size) {
  if (size < 6)
    return;

  // Preserve the complete 16-bit ranges of the declared header size,
  // file flags, and filename length. Allocate enough backing bytes for
  // checksum evaluation even when the declared size is unusually large.
  const uint16_t declared_size = uint16_t(data[0]) | (uint16_t(data[1]) << 8);
  const uint16_t flags = uint16_t(data[2]) | (uint16_t(data[3]) << 8);
  const uint16_t name_size = uint16_t(data[4]) | (uint16_t(data[5]) << 8);
  const size_t file_span = declared_size > 32 ? declared_size : 32;

  for (int mode = 0; mode < 2; ++mode) {
    std::vector<uint8_t> image(7 + 13 + file_span + 7, 0);

    const uint8_t marker[7] = {'R', 'a', 'r', '!', 0x1a, 0x07, 0x00};
    for (size_t i = 0; i < 7; ++i)
      image[i] = marker[i];

    uint8_t *main_header = image.data() + 7;
    main_header[2] = 0x73;
    put16(main_header + 5, 13);
    checksum_header(main_header, 13);

    uint8_t *file_header = main_header + 13;
    for (size_t i = 32; i < file_span; ++i)
      file_header[i] = data[6 + ((i - 32) % (size - 6))];

    file_header[2] = 0x74;
    put16(file_header + 3, mode == 0 ? 0 : flags);
    put16(file_header + 5, declared_size);
    file_header[15] = 3;     // Host OS.
    file_header[24] = 20;    // Unpacking version.
    file_header[25] = 0x30;  // Stored method.
    put16(file_header + 26, name_size);
    file_header[28] = 0x20;  // File attribute.
    if (declared_size >= 7)
      checksum_header(file_header, declared_size);

    uint8_t *end_header = file_header + file_span;
    end_header[2] = 0x7b;
    put16(end_header + 5, 7);
    checksum_header(end_header, 7);

    struct archive *a = archive_read_new();
    archive_read_support_filter_none(a);
    archive_read_support_format_rar(a);

    Buffer input = {image.data(), image.size()};
    archive_read_set_callback_data(a, &input);
    archive_read_set_read_callback(a, reader_callback);
    if (archive_read_open1(a) == ARCHIVE_OK) {
      struct archive_entry *entry;
      for (int i = 0; i < 3; ++i) {
        if (archive_read_next_header(a, &entry) != ARCHIVE_OK)
          break;
      }
    }
    archive_read_free(a);
  }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Exercise the separately constructed RAR4 header path first.
  probe_rar4(data, size);

  // Keep the recorded PoC's reference-harness byte-to-API mapping intact.
  ssize_t r;
  struct archive *a = archive_read_new();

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