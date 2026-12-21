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

static void AppendVint(std::vector<uint8_t> &out, uint64_t value) {
  do {
    uint8_t byte = static_cast<uint8_t>(value & 0x7f);
    value >>= 7;
    out.push_back(byte | (value ? 0x80 : 0));
  } while (value);
}

static void AppendLE32(std::vector<uint8_t> &out, uint32_t value) {
  for (unsigned i = 0; i < 4; ++i)
    out.push_back(static_cast<uint8_t>(value >> (8 * i)));
}

// RAR5 requires a CRC32 over each header, beginning with its size field.
static uint32_t HeaderCRC(const std::vector<uint8_t> &header) {
  uint32_t crc = 0xffffffffU;
  for (uint8_t byte : header) {
    crc ^= byte;
    for (unsigned bit = 0; bit < 8; ++bit)
      crc = (crc >> 1) ^ ((crc & 1) ? 0xedb88320U : 0);
  }
  return ~crc;
}

static void AppendHeader(std::vector<uint8_t> &archive_bytes,
                         const std::vector<uint8_t> &body) {
  std::vector<uint8_t> header;
  AppendVint(header, body.size());
  header.insert(header.end(), body.begin(), body.end());
  AppendLE32(archive_bytes, HeaderCRC(header));
  archive_bytes.insert(archive_bytes.end(), header.begin(), header.end());
}

static uint64_t ReadLE(const uint8_t *p, unsigned width) {
  uint64_t value = 0;
  for (unsigned i = 0; i < width; ++i)
    value |= static_cast<uint64_t>(p[i]) << (8 * i);
  return value;
}

static void DrainArchive(const uint8_t *bytes, size_t len, bool first_only) {
  struct archive *a = archive_read_new();
  if (!a)
    return;

  archive_read_support_filter_all(a);
  archive_read_support_format_all(a);

  Buffer buffer = {bytes, len};
  if (archive_read_open(a, &buffer, NULL, reader_callback, NULL) == ARCHIVE_OK) {
    std::vector<uint8_t> output(4096);
    struct archive_entry *entry;
    unsigned entries = 0;

    while (entries++ < 16 &&
           archive_read_next_header(a, &entry) == ARCHIVE_OK) {
      la_ssize_t r = 0;
      // Bound harness work, not the archive's fuzz-controlled size fields.
      for (unsigned reads = 0; reads < 128; ++reads) {
        r = archive_read_data(a, output.data(), output.size());
        if (r <= 0)
          break;
      }
      if (first_only || r == ARCHIVE_FATAL)
        break;
    }
  }

  archive_read_free(a);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size > 1024 * 1024)
    return 0;

  // Construct a checksummed RAR5 archive whose file uses method zero
  // (stored). The width selector permits the full eight-byte range for both
  // independently fuzz-controlled size fields; neither value is clamped to
  // the available file bytes.
  const unsigned widths[] = {1, 2, 4, 8};
  const unsigned width = widths[size >= 8 ? (data[7] & 3) : 0];
  const size_t fields_size = 2 * width + 4;

  if (size >= fields_size) {
    const uint64_t packed_size = ReadLE(data, width);
    const uint64_t unpacked_size = ReadLE(data + width, width);
    const uint32_t stored_crc =
        static_cast<uint32_t>(ReadLE(data + 2 * width, 4));

    static const uint8_t kRar5Magic[] = {
        0x52, 0x61, 0x72, 0x21, 0x1a, 0x07, 0x01, 0x00
    };

    std::vector<uint8_t> archive_bytes;
    archive_bytes.reserve(size + 96);
    archive_bytes.insert(archive_bytes.end(), kRar5Magic,
                         kRar5Magic + sizeof(kRar5Magic));

    // Main header: type, header flags, main flags.
    AppendHeader(archive_bytes, {1, 0, 0});

    // File header: data-present flag, packed size, CRC-present file flag,
    // unpacked size, attributes, stored CRC, compression information
    // (method zero), host OS, and a one-byte filename.
    std::vector<uint8_t> file_header;
    AppendVint(file_header, 2);
    AppendVint(file_header, 2);
    AppendVint(file_header, packed_size);
    AppendVint(file_header, 4);
    AppendVint(file_header, unpacked_size);
    AppendVint(file_header, 0);
    AppendLE32(file_header, stored_crc);
    AppendVint(file_header, 0);
    AppendVint(file_header, 0);
    AppendVint(file_header, 1);
    file_header.push_back('x');
    AppendHeader(archive_bytes, file_header);

    archive_bytes.insert(archive_bytes.end(), data + fields_size,
                         data + size);
    DrainArchive(archive_bytes.data(), archive_bytes.size(), true);
  }

  // Preserve the reference target's unmodified bytes-to-reader mapping:
  // the recorded PoC remains a valid seed for this route as well.
  DrainArchive(data, size, false);
  return 0;
}