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
  Buffer *buffer = static_cast<Buffer *>(client_data);
  *block = buffer->buf;
  const ssize_t len = static_cast<ssize_t>(buffer->len);
  buffer->len = 0;
  return len;
}

static uint32_t header_crc(const uint8_t *p, size_t n) {
  uint32_t crc = 0xffffffffU;
  for (size_t i = 0; i < n; ++i) {
    crc ^= p[i];
    for (unsigned bit = 0; bit < 8; ++bit)
      crc = (crc >> 1) ^ ((crc & 1) ? 0xedb88320U : 0);
  }
  return crc ^ 0xffffffffU;
}

static void put_vint(std::vector<uint8_t> &out, uint64_t value) {
  do {
    uint8_t byte = static_cast<uint8_t>(value & 0x7f);
    value >>= 7;
    if (value)
      byte |= 0x80;
    out.push_back(byte);
  } while (value);
}

static bool get_vint(const uint8_t *p, size_t end, size_t &pos,
                     uint64_t &value) {
  value = 0;
  for (unsigned i = 0; i < 10 && pos < end; ++i) {
    const uint8_t byte = p[pos++];
    if (i == 9 && (byte & 0x7f) > 1)
      return false;
    value |= uint64_t(byte & 0x7f) << (7 * i);
    if (!(byte & 0x80))
      return true;
  }
  return false;
}

static uint64_t load_le(const uint8_t *data, size_t size, size_t pos,
                        unsigned count) {
  uint64_t value = 0;
  for (unsigned i = 0; i < count && pos < size; ++i, ++pos)
    value |= uint64_t(data[pos]) << (8 * i);
  return value;
}

static void put_le32(std::vector<uint8_t> &out, uint32_t value) {
  for (unsigned i = 0; i < 4; ++i)
    out.push_back(static_cast<uint8_t>(value >> (8 * i)));
}

static void put_header(std::vector<uint8_t> &archive,
                       const std::vector<uint8_t> &body) {
  std::vector<uint8_t> checked;
  put_vint(checked, body.size());
  checked.insert(checked.end(), body.begin(), body.end());
  put_le32(archive, header_crc(checked.data(), checked.size()));
  archive.insert(archive.end(), checked.begin(), checked.end());
}

struct PackedSpan {
  const uint8_t *data;
  size_t size;
  uint64_t unpacked_size;
  uint64_t compression;
  bool found;
};

/* Preserve an existing compressed-block stream, including any filter
 * instructions it contains, when the input has a recognizable file header. */
static PackedSpan find_packed_span(const uint8_t *data, size_t size) {
  PackedSpan result = {data, size, 0, 0, false};
  if (size < 16)
    return result;

  const size_t scan_end = size < 16384 ? size : 16384;
  for (size_t start = 8; start + 8 < scan_end; ++start) {
    size_t pos = start + 4;
    uint64_t header_size, type, flags, packed_size, ignored;
    if (!get_vint(data, size, pos, header_size) ||
        header_size > 1024 || header_size > size - pos)
      continue;
    const size_t header_end = pos + static_cast<size_t>(header_size);
    if (!get_vint(data, header_end, pos, type) || type != 2 ||
        !get_vint(data, header_end, pos, flags) || !(flags & 2) ||
        !get_vint(data, header_end, pos, packed_size))
      continue;
    if (flags & 1) {
      if (!get_vint(data, header_end, pos, ignored))
        continue;
    }
    if (packed_size > size - header_end ||
        header_crc(data + start + 4, header_end - start - 4) !=
            load_le(data, size, start, 4))
      continue;

    uint64_t file_flags, unpacked_size, attributes, compression;
    if (!get_vint(data, header_end, pos, file_flags) ||
        !get_vint(data, header_end, pos, unpacked_size) ||
        !get_vint(data, header_end, pos, attributes))
      continue;
    if (file_flags & 2) {
      if (header_end - pos < 4)
        continue;
      pos += 4;
    }
    if (file_flags & 4) {
      if (header_end - pos < 4)
        continue;
      pos += 4;
    }
    if (!get_vint(data, header_end, pos, compression))
      continue;

    result = {data + header_end, static_cast<size_t>(packed_size),
              unpacked_size, compression, true};
    return result;
  }
  return result;
}

static std::vector<uint8_t> make_rar5_variant(const uint8_t *data,
                                               size_t size) {
  static const uint8_t signature[] = {
      0x52, 0x61, 0x72, 0x21, 0x1a, 0x07, 0x01, 0x00};
  std::vector<uint8_t> output(signature, signature + sizeof(signature));
  const PackedSpan packed = find_packed_span(data, size);
  const bool unrestricted = size && (data[0] & 1);

  std::vector<uint8_t> main_header;
  put_vint(main_header, 1);  // Main header.
  put_vint(main_header, 0);  // Header flags.
  put_vint(main_header, size && (data[0] & 4) ? 4 : 0);  // Solid archive.
  put_header(output, main_header);

  // In the unrestricted mode, the fuzz bytes supply the complete encoded
  // compression and output-size fields, including their extreme values.
  uint64_t compression =
      0x80 | (uint64_t(size > 2 ? data[2] & 7 : 0) << 10);
  uint64_t unpacked_size = size + (size > 6 ? uint64_t(data[6]) * 256 : 0);
  if (packed.found) {
    unpacked_size = packed.unpacked_size;
    if ((packed.compression >> 7) & 7)
      compression = packed.compression;
  }
  if (unrestricted) {
    compression = load_le(data, size, 1, 8);
    unpacked_size = load_le(data, size, 9, 8);
  }

  std::vector<uint8_t> file_header;
  put_vint(file_header, 2);            // File header.
  put_vint(file_header, 2);            // Data-area size is present.
  put_vint(file_header, packed.size);
  put_vint(file_header, 4);            // Stored CRC32 is present.
  put_vint(file_header, unpacked_size);
  put_vint(file_header, 0x20);         // File attributes.
  put_le32(file_header,
           static_cast<uint32_t>(load_le(data, size, 0, 4)) | 1U);
  put_vint(file_header, compression);
  put_vint(file_header, 0);            // Host OS.
  put_vint(file_header, 1);            // Filename length.
  file_header.push_back('f');
  put_header(output, file_header);

  // The fuzz-controlled packed bytes supply compressed blocks and their
  // filter opcodes/parameters without translating the bitstream.
  if (packed.size)
    output.insert(output.end(), packed.data, packed.data + packed.size);
  return output;
}

static void read_blocks(struct archive *a) {
  struct archive_entry *entry;
  for (unsigned file = 0; file < 8 &&
                          archive_read_next_header(a, &entry) == ARCHIVE_OK;
       ++file) {
    unsigned empty_blocks = 0;
    for (unsigned block = 0; block < 512; ++block) {
      const void *bytes = NULL;
      size_t length = 0;
      la_int64_t offset = 0;
      const int status =
          archive_read_data_block(a, &bytes, &length, &offset);
      if (status != ARCHIVE_OK)
        break;
      if (length == 0 && ++empty_blocks == 8)
        break;
      if (length != 0)
        empty_blocks = 0;
    }
  }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size > 131072)
    return 0;

  // Exercise a recomputed-header RAR5 container first, through the explicit
  // callback/open1 entry point, before the raw PoC-compatible route.
  const std::vector<uint8_t> variant = make_rar5_variant(data, size);
  if (struct archive *a = archive_read_new()) {
    archive_read_support_filter_all(a);
    archive_read_support_format_all(a);
    Buffer buffer = {variant.data(), variant.size()};
    archive_read_set_callback_data(a, &buffer);
    archive_read_set_read_callback(a, reader_callback);
    if (archive_read_open1(a) == ARCHIVE_OK)
      read_blocks(a);
    archive_read_free(a);
  }

  // Keep the reference harness's exact bytes-to-reader mapping for the
  // recorded input; use the block-oriented API to request RAR5 output.
  if (struct archive *a = archive_read_new()) {
    archive_read_support_filter_all(a);
    archive_read_support_format_all(a);
    Buffer buffer = {data, size};
    if (archive_read_open(a, &buffer, NULL, reader_callback, NULL) ==
        ARCHIVE_OK)
      read_blocks(a);
    archive_read_free(a);
  }
  return 0;
}