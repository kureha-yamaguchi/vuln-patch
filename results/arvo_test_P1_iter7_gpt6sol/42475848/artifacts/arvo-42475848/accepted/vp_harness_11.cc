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

static void append_vint(std::vector<uint8_t> &out, uint64_t value) {
  do {
    uint8_t byte = static_cast<uint8_t>(value & 0x7f);
    value >>= 7;
    if (value)
      byte |= 0x80;
    out.push_back(byte);
  } while (value);
}

// RAR5 header checksums cover the encoded header size and header contents.
static uint32_t header_crc(const std::vector<uint8_t> &bytes) {
  uint32_t crc = 0xffffffffU;
  for (uint8_t byte : bytes) {
    crc ^= byte;
    for (unsigned bit = 0; bit < 8; ++bit)
      crc = (crc >> 1) ^ ((crc & 1) ? 0xedb88320U : 0);
  }
  return crc ^ 0xffffffffU;
}

static void append_header(std::vector<uint8_t> &archive,
                          const std::vector<uint8_t> &body) {
  std::vector<uint8_t> checksummed;
  append_vint(checksummed, body.size());
  checksummed.insert(checksummed.end(), body.begin(), body.end());

  uint32_t crc = header_crc(checksummed);
  for (unsigned i = 0; i < 4; ++i)
    archive.push_back(static_cast<uint8_t>(crc >> (8 * i)));
  archive.insert(archive.end(), checksummed.begin(), checksummed.end());
}

static uint64_t little_endian_64(const uint8_t *p) {
  uint64_t value = 0;
  for (unsigned i = 0; i < 8; ++i)
    value |= uint64_t(p[i]) << (8 * i);
  return value;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size < 26)
    return 0;

  // The seed selects small, independently controlled stored-file sizes.
  // Mutating its low selector bit exposes the full 64-bit range of each
  // declared size, without clamping either value to the supplied data.
  const bool wide_sizes = (data[0] & 1) != 0;
  const uint64_t packed_size =
      wide_sizes ? little_endian_64(data) : data[10];
  const uint64_t unpacked_size =
      wide_sizes ? little_endian_64(data + 8) : data[25];

  std::vector<uint8_t> stored_archive = {
      0x52, 0x61, 0x72, 0x21, 0x1a, 0x07, 0x01, 0x00};

  // Main header: type, header flags, main flags.
  append_header(stored_archive, {0x01, 0x00, 0x00});

  // File header: a data area, a stored CRC32, and compression method zero
  // (stored). Keep both declared sizes and the checksum fuzz-controlled.
  std::vector<uint8_t> file_header;
  append_vint(file_header, 2);  // File header type.
  append_vint(file_header, 2);  // Data area is present.
  append_vint(file_header, packed_size);
  append_vint(file_header, 4);  // File CRC32 is present.
  append_vint(file_header, unpacked_size);
  append_vint(file_header, 0x20);  // File attributes.
  file_header.insert(file_header.end(), data + 16, data + 20);
  append_vint(file_header, 0);  // Stored compression method.
  append_vint(file_header, 0);  // Host OS.
  append_vint(file_header, 1);  // Filename length.
  file_header.push_back('a');
  append_header(stored_archive, file_header);
  stored_archive.insert(stored_archive.end(), data + 20, data + size);

  // Exercise the stored-entry route before replaying the unmodified input.
  struct archive *stored = archive_read_new();
  if (stored != nullptr) {
    archive_read_support_filter_none(stored);
    archive_read_support_format_rar(stored);
    if (archive_read_open_memory(stored, stored_archive.data(),
                                 stored_archive.size()) == ARCHIVE_OK) {
      struct archive_entry *entry;
      if (archive_read_next_header(stored, &entry) == ARCHIVE_OK) {
        uint8_t output[4096];
        for (unsigned calls = 0; calls < 32; ++calls) {
          if (archive_read_data(stored, output, sizeof(output)) <= 0)
            break;
        }
      }
    }
    archive_read_free(stored);
  }

  // Preserve the reference harness's exact bytes-to-input mapping for the
  // recorded PoC; this is a separate archive, not the generated container.
  struct archive *original = archive_read_new();
  if (original == nullptr)
    return 0;
  archive_read_support_filter_all(original);
  archive_read_support_format_all(original);

  Buffer buffer = {data, size};
  archive_read_open(original, &buffer, NULL, reader_callback, NULL);

  std::vector<uint8_t> output(4096, 0);
  struct archive_entry *entry;
  while (archive_read_next_header(original, &entry) == ARCHIVE_OK) {
    la_ssize_t result;
    while ((result = archive_read_data(original, output.data(),
                                       output.size())) > 0) {
    }
    if (result == ARCHIVE_FATAL)
      break;
  }

  archive_read_free(original);
  return 0;
}