#include <stddef.h>
#include <stdint.h>
#include <vector>
#include "archive.h"

struct Buffer {
  const uint8_t *buf;
  size_t len;
};

ssize_t reader_callback(struct archive *a, void *client_data,
                        const void **block) {
  Buffer *buffer = reinterpret_cast<Buffer *>(client_data);
  *block = buffer->buf;
  ssize_t len = buffer->len;
  buffer->len = 0;
  return len;
}

static uint64_t read_le64(const uint8_t *p) {
  uint64_t value = 0;
  for (unsigned i = 0; i < 8; ++i)
    value |= uint64_t(p[i]) << (8 * i);
  return value;
}

static void append_vint(std::vector<uint8_t> &out, uint64_t value) {
  do {
    uint8_t byte = static_cast<uint8_t>(value & 0x7f);
    value >>= 7;
    if (value)
      byte |= 0x80;
    out.push_back(byte);
  } while (value);
}

static void append_le32(std::vector<uint8_t> &out, uint32_t value) {
  for (unsigned i = 0; i < 4; ++i)
    out.push_back(static_cast<uint8_t>(value >> (8 * i)));
}

// RAR5 header checksums cover the encoded header size and header body.
static void append_rar5_header(std::vector<uint8_t> &out,
                               const std::vector<uint8_t> &body) {
  std::vector<uint8_t> checked;
  append_vint(checked, body.size());
  checked.insert(checked.end(), body.begin(), body.end());

  uint32_t checksum = 0xffffffffU;
  for (uint8_t byte : checked) {
    checksum ^= byte;
    for (unsigned bit = 0; bit < 8; ++bit)
      checksum = (checksum >> 1) ^
                 ((checksum & 1) ? 0xedb88320U : 0);
  }
  append_le32(out, ~checksum);
  out.insert(out.end(), checked.begin(), checked.end());
}

static void exercise_stored(const uint8_t *data, size_t size,
                            uint64_t packed_size, uint64_t unpacked_size) {
  static const uint8_t signature[] = {
      'R', 'a', 'r', '!', 0x1a, 0x07, 0x01, 0x00
  };

  std::vector<uint8_t> archive_bytes(signature, signature + sizeof(signature));

  // Main header: type, header flags, archive flags.
  append_rar5_header(archive_bytes, {1, 0, 0});

  // File header: data-bearing header, stored method, and a file CRC32.
  std::vector<uint8_t> file_header;
  append_vint(file_header, 2);  // File header type.
  append_vint(file_header, 2);  // Data-size field is present.
  append_vint(file_header, packed_size);
  append_vint(file_header, 4);  // File CRC32 is present.
  append_vint(file_header, unpacked_size);
  append_vint(file_header, 0);  // File attributes.
  for (size_t i = 16; i < 20; ++i)
    file_header.push_back(data[i]);
  append_vint(file_header, 0);  // Stored compression method.
  append_vint(file_header, 1);  // Host OS.
  append_vint(file_header, 1);  // Filename length.
  file_header.push_back('f');
  append_rar5_header(archive_bytes, file_header);

  archive_bytes.insert(archive_bytes.end(), data + 20, data + size);

  struct archive *a = archive_read_new();
  if (!a)
    return;
  archive_read_support_filter_all(a);
  archive_read_support_format_all(a);

  Buffer buffer = {archive_bytes.data(), archive_bytes.size()};
  archive_read_open(a, &buffer, NULL, reader_callback, NULL);

  struct archive_entry *entry;
  if (archive_read_next_header(a, &entry) == ARCHIVE_OK) {
    std::vector<uint8_t> output(getpagesize(), 0);
    for (unsigned reads = 0; reads < 128; ++reads) {
      if (archive_read_data(a, output.data(), output.size()) <= 0)
        break;
    }
  }
  archive_read_free(a);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Preserve the reference target's byte-to-API mapping. In particular, the
  // recorded PoC is opened unchanged before constructing any stored variants.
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

  if (size < 20)
    return 0;

  const uint64_t declared_packed = read_le64(data);
  const uint64_t declared_unpacked = read_le64(data + 8);
  const uint64_t available = size - 20;

  // Exercise unrestricted declared sizes as well as headers that let the
  // stored-data path consume the fuzz-controlled bytes already available.
  exercise_stored(data, size, declared_packed, declared_unpacked);
  exercise_stored(data, size, available, declared_unpacked);
  exercise_stored(data, size, available, available);
  return 0;
}