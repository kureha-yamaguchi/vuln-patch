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

static void append_vint(std::vector<uint8_t> &out, uint64_t value) {
  do {
    uint8_t byte = static_cast<uint8_t>(value & 0x7f);
    value >>= 7;
    out.push_back(static_cast<uint8_t>(byte | (value ? 0x80 : 0)));
  } while (value);
}

static uint32_t header_crc(const std::vector<uint8_t> &bytes) {
  uint32_t crc = 0xffffffffu;
  for (uint8_t byte : bytes) {
    crc ^= byte;
    for (unsigned bit = 0; bit < 8; ++bit)
      crc = (crc >> 1) ^ ((crc & 1) ? 0xedb88320u : 0);
  }
  return ~crc;
}

static void append_header(std::vector<uint8_t> &out, uint64_t type,
                          uint64_t flags, size_t data_size,
                          const std::vector<uint8_t> &fields) {
  std::vector<uint8_t> body;
  append_vint(body, type);
  append_vint(body, flags);
  if (flags & 2)
    append_vint(body, data_size);
  body.insert(body.end(), fields.begin(), fields.end());

  std::vector<uint8_t> checked;
  append_vint(checked, body.size());
  checked.insert(checked.end(), body.begin(), body.end());

  uint32_t crc = header_crc(checked);
  for (unsigned i = 0; i < 4; ++i)
    out.push_back(static_cast<uint8_t>(crc >> (8 * i)));
  out.insert(out.end(), checked.begin(), checked.end());
}

static void append_signature(std::vector<uint8_t> &out) {
  static const uint8_t signature[] = {
      0x52, 0x61, 0x72, 0x21, 0x1a, 0x07, 0x01, 0x00};
  out.insert(out.end(), signature, signature + sizeof(signature));
}

static std::vector<uint8_t> make_split_rar5(const uint8_t *data,
                                             size_t size) {
  std::vector<uint8_t> out;
  if (size < 5)
    return out;

  // A one-byte block-size field exposes its entire encoded range. Its
  // final-bit position and the table/command stream also come from input.
  const size_t block_size = data[0];
  if (block_size < 2)
    return out;
  const size_t first_part = 1 + data[2] % (block_size - 1);

  std::vector<uint8_t> block;
  const uint8_t flags = static_cast<uint8_t>(0xc0 | (data[1] & 7));
  const uint8_t encoded_size = static_cast<uint8_t>(block_size);
  block.push_back(flags);
  block.push_back(static_cast<uint8_t>(0x5a ^ flags ^ encoded_size));
  block.push_back(encoded_size);
  for (size_t i = 0; i < block_size; ++i)
    block.push_back(data[4 + i % (size - 4)]);

  std::vector<uint8_t> first_main;
  append_vint(first_main, 3);  // Volume, with a volume number.
  append_vint(first_main, 0);
  std::vector<uint8_t> second_main;
  append_vint(second_main, 3);
  append_vint(second_main, 1);

  std::vector<uint8_t> file;
  append_vint(file, 0);       // File flags.
  append_vint(file, 2048);    // Unpacked size.
  append_vint(file, 0);       // Attributes.
  append_vint(file, 0x80);    // Compressed method, smallest dictionary.
  append_vint(file, 1);       // Host OS.
  append_vint(file, 1);       // Name length.
  file.push_back('f');

  std::vector<uint8_t> end_flags;
  append_vint(end_flags, 0);

  append_signature(out);
  append_header(out, 1, 0, 0, first_main);
  append_header(out, 2, 2 | 0x10, 3 + first_part, file);
  out.insert(out.end(), block.begin(), block.begin() + 3 + first_part);
  append_header(out, 5, 0, 0, end_flags);

  append_signature(out);
  append_header(out, 1, 0, 0, second_main);
  append_header(out, 2, 2 | 0x08, block_size - first_part, file);
  out.insert(out.end(), block.begin() + 3 + first_part, block.end());
  append_header(out, 5, 0, 0, end_flags);
  return out;
}

static void drain(struct archive *a) {
  uint8_t output[4096];
  struct archive_entry *entry = nullptr;
  for (unsigned header_count = 0; header_count < 16; ++header_count) {
    int ret = archive_read_next_header(a, &entry);
    if (ret == ARCHIVE_EOF || ret == ARCHIVE_FATAL)
      break;
    if (ret == ARCHIVE_RETRY)
      continue;

    for (unsigned read_count = 0; read_count < 64; ++read_count) {
      if (archive_read_data(a, output, sizeof(output)) <= 0)
        break;
    }
  }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Exercise a constructed split-volume block first. Setting the read
  // callback and opening with open1 is an independent public input route;
  // the callback still supplies the complete byte buffer unchanged.
  if (size >= 5 && size <= 4096) {
    std::vector<uint8_t> split = make_split_rar5(data, size);
    if (!split.empty()) {
      struct archive *a = archive_read_new();
      if (a) {
        archive_read_support_filter_all(a);
        archive_read_support_format_all(a);
        Buffer buffer = {split.data(), split.size()};
        archive_read_set_callback_data(a, &buffer);
        archive_read_set_read_callback(a, reader_callback);
        if (archive_read_open1(a) == ARCHIVE_OK)
          drain(a);
        archive_read_free(a);
      }
    }
  }

  // Preserve the reference harness's exact raw-byte mapping for the
  // recorded seed and mutations of it.
  struct archive *a = archive_read_new();
  if (!a)
    return 0;
  archive_read_support_filter_all(a);
  archive_read_support_format_all(a);
  Buffer buffer = {data, size};
  if (archive_read_open(a, &buffer, NULL, reader_callback, NULL) == ARCHIVE_OK)
    drain(a);
  archive_read_free(a);
  return 0;
}