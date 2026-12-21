#include <stddef.h>
#include <stdint.h>
#include <vector>
#include "archive.h"

// Compute the checksum needed to construct a valid RAR4 header. Parsing and
// checksum validation are still performed by libarchive.
static void set_rar4_header_crc(std::vector<uint8_t>& header) {
  uint32_t crc = 0xffffffffU;
  for (size_t i = 2; i < header.size(); ++i) {
    crc ^= header[i];
    for (unsigned bit = 0; bit < 8; ++bit)
      crc = (crc >> 1) ^ ((crc & 1) ? 0xedb88320U : 0);
  }
  crc ^= 0xffffffffU;
  header[0] = static_cast<uint8_t>(crc);
  header[1] = static_cast<uint8_t>(crc >> 8);
}

static void append_rar4_file(std::vector<uint8_t>& archive_bytes,
                             const uint8_t *data, size_t size,
                             size_t file_index) {
  // A stored, empty file: the packed and unpacked sizes and file CRC are zero.
  // Keep the fixed fields consistent while varying the header's name span.
  const size_t name_length =
      size == 0 ? 1 : 1 + data[file_index % size];
  const uint16_t header_size = static_cast<uint16_t>(32 + name_length);

  std::vector<uint8_t> header(32 + name_length, 0);
  header[2] = 0x74;                    // File header.
  header[3] = 0x00;
  header[4] = 0x80;                    // LONG_BLOCK.
  header[5] = static_cast<uint8_t>(header_size);
  header[6] = static_cast<uint8_t>(header_size >> 8);
  header[15] = 0;                     // DOS host.
  header[24] = 20;                    // Unpack version.
  header[25] = 0x30;                  // Stored method.
  header[26] = static_cast<uint8_t>(name_length);
  header[27] = static_cast<uint8_t>(name_length >> 8);
  header[28] = 0x20;                  // Regular-file attribute.

  for (size_t i = 0; i < name_length; ++i) {
    const uint8_t byte =
        size == 0 ? 0 : data[(file_index + i) % size];
    header[32 + i] = static_cast<uint8_t>('a' + byte % 26);
  }

  set_rar4_header_crc(header);
  archive_bytes.insert(archive_bytes.end(), header.begin(), header.end());
}

static void probe_rar4(const uint8_t *data, size_t size) {
  std::vector<uint8_t> archive_bytes = {
      0x52, 0x61, 0x72, 0x21, 0x1a, 0x07, 0x00
  };

  std::vector<uint8_t> main_header = {
      0, 0, 0x73, 0, 0, 13, 0, 0, 0, 0, 0, 0, 0
  };
  set_rar4_header_crc(main_header);
  archive_bytes.insert(archive_bytes.end(),
                       main_header.begin(), main_header.end());

  append_rar4_file(archive_bytes, data, size, 0);
  append_rar4_file(archive_bytes, data, size, 1);

  std::vector<uint8_t> end_header = {0, 0, 0x7b, 0, 0, 7, 0};
  set_rar4_header_crc(end_header);
  archive_bytes.insert(archive_bytes.end(),
                       end_header.begin(), end_header.end());

  struct archive *a = archive_read_new();
  if (a == nullptr)
    return;

  archive_read_support_filter_none(a);
  archive_read_support_format_rar(a);

  // This separate public opening path drives the constructed RAR4 headers
  // through libarchive's header reader before the original input is opened.
  if (archive_read_open_memory2(a, archive_bytes.data(),
                                archive_bytes.size(), 64) == ARCHIVE_OK) {
    struct archive_entry *entry;
    for (unsigned i = 0; i < 3; ++i) {
      if (archive_read_next_header(a, &entry) != ARCHIVE_OK)
        break;
    }
  }
  archive_read_free(a);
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
  probe_rar4(data, size);

  // Preserve the reference target's byte-to-API mapping for the recorded
  // input: no prefix is consumed and the original buffer is passed directly.
  struct archive *a = archive_read_new();
  if (a == nullptr)
    return 0;

  archive_read_support_filter_all(a);
  archive_read_support_format_all(a);

  Buffer buffer = {data, size};
  archive_read_open(a, &buffer, NULL, reader_callback, NULL);

  std::vector<uint8_t> data_buffer(getpagesize(), 0);
  struct archive_entry *entry;
  ssize_t r;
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