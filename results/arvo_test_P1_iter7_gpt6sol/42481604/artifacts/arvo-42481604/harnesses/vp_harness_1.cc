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

static void drain_archive(const uint8_t *data, size_t size) {
  struct archive *a = archive_read_new();
  if (!a)
    return;

  archive_read_support_filter_all(a);
  archive_read_support_format_all(a);

  Buffer input = {data, size};
  if (archive_read_open(a, &input, NULL, reader_callback, NULL) == ARCHIVE_OK) {
    std::vector<uint8_t> output(getpagesize(), 0);
    struct archive_entry *entry;

    for (unsigned headers = 0; headers < 8; ++headers) {
      int ret = archive_read_next_header(a, &entry);
      if (ret == ARCHIVE_EOF || ret == ARCHIVE_FATAL)
        break;
      if (ret == ARCHIVE_RETRY)
        continue;

      for (unsigned reads = 0; reads < 256; ++reads) {
        ssize_t n = archive_read_data(a, output.data(), output.size());
        if (n <= 0) {
          if (n == ARCHIVE_FATAL)
            headers = 8;
          break;
        }
      }
    }
  }

  archive_read_free(a);
}

static void put_vint(std::vector<uint8_t> &out, uint64_t value) {
  do {
    uint8_t byte = static_cast<uint8_t>(value & 0x7f);
    value >>= 7;
    out.push_back(static_cast<uint8_t>(byte | (value ? 0x80 : 0)));
  } while (value);
}

static void put_header(std::vector<uint8_t> &archive, uint64_t type,
                       uint64_t flags, size_t data_size,
                       const std::vector<uint8_t> &body) {
  std::vector<uint8_t> fields;
  put_vint(fields, type);
  put_vint(fields, flags);
  if (flags & 2)
    put_vint(fields, data_size);
  fields.insert(fields.end(), body.begin(), body.end());

  std::vector<uint8_t> covered;
  put_vint(covered, fields.size());
  covered.insert(covered.end(), fields.begin(), fields.end());

  uint32_t crc = 0xffffffffU;
  for (uint8_t byte : covered) {
    crc ^= byte;
    for (unsigned bit = 0; bit < 8; ++bit)
      crc = (crc >> 1) ^ ((crc & 1) ? 0xedb88320U : 0);
  }
  crc = ~crc;

  for (unsigned i = 0; i < 4; ++i)
    archive.push_back(static_cast<uint8_t>(crc >> (8 * i)));
  archive.insert(archive.end(), covered.begin(), covered.end());
}

static void put_signature(std::vector<uint8_t> &archive) {
  static const uint8_t signature[] = {
      0x52, 0x61, 0x72, 0x21, 0x1a, 0x07, 0x01, 0x00};
  archive.insert(archive.end(), signature, signature + sizeof(signature));
}

struct BitWriter {
  std::vector<uint8_t> bytes;
  unsigned bit = 0;

  void put(unsigned value, unsigned count) {
    for (unsigned n = count; n != 0; --n) {
      if (bit == 0)
        bytes.push_back(0);
      bytes.back() |= static_cast<uint8_t>(((value >> (n - 1)) & 1)
                                           << (7 - bit));
      bit = (bit + 1) & 7;
    }
  }
};

static std::vector<uint8_t> make_split_archive(const uint8_t *data,
                                               size_t size) {
  // The bit-length alphabet has two one-bit symbols: 0 (unused Huffman
  // code) and 1 (one-bit Huffman code). Populate the literal and distance
  // tables so a command can reach the distance-table decode near block end.
  const unsigned literal = data[18];
  const unsigned command = 262 + data[12] % 44;
  const unsigned distance = data[15] & 63;

  BitWriter bits;
  for (unsigned i = 0; i < 20; ++i)
    bits.put(i < 2 ? 1 : 0, 4);

  for (unsigned i = 0; i < 430; ++i) {
    bool one = (i == literal || i == command ||
                i == 306 || i == 306 + (distance ? distance : 1) ||
                i == 370 || i == 371 || i == 386 || i == 387);
    bits.put(one ? 1 : 0, 1);
  }

  // With 430 table entries, the command starts at the final bit of a
  // byte. Its one-bit decode can advance into the next byte, leaving
  // only two allocated bytes for the distance-table decode_number call.
  bits.put(0, 1);                  // A literal before the command.
  bits.put(data[9] & 1, 1);        // Literal or length/distance command.
  bits.put(data[19], 8);           // Fuzz-controlled distance-code bits.
  bits.put(data[20], 8);
  for (unsigned i = 0; i < data[12]; ++i)
    bits.put(data[(21 + i) % size], 8);

  const size_t block_size = bits.bytes.size();
  const size_t split = 5 + data[14] % (block_size - 5);

  std::vector<uint8_t> result;
  put_signature(result);

  std::vector<uint8_t> main_body;
  put_vint(main_body, 1);  // Volume archive.
  put_header(result, 1, 0, 0, main_body);

  std::vector<uint8_t> file_body;
  put_vint(file_body, 0);       // File flags.
  put_vint(file_body, 4096);    // Unpacked size.
  put_vint(file_body, 0x20);    // File attributes.
  put_vint(file_body, 0x80);    // Compressed RAR5 method.
  put_vint(file_body, 0);       // Host OS.
  put_vint(file_body, 1);       // Name length.
  file_body.push_back('x');

  // First volume: file data contains the block header and only the
  // beginning of its compressed bitstream.
  put_header(result, 2, 2 | 0x10, 4 + split, file_body);

  const uint8_t block_flags =
      static_cast<uint8_t>(0x80 | 0x40 | 0x08 | (data[13] & 7));
  result.push_back(block_flags);
  result.push_back(static_cast<uint8_t>(
      0x5a ^ block_flags ^ block_size ^ (block_size >> 8)));
  result.push_back(static_cast<uint8_t>(block_size));
  result.push_back(static_cast<uint8_t>(block_size >> 8));
  result.insert(result.end(), bits.bytes.begin(), bits.bytes.begin() + split);

  std::vector<uint8_t> end_body;
  put_vint(end_body, 1);  // Next volume follows.
  put_header(result, 5, 0, 0, end_body);

  put_signature(result);
  std::vector<uint8_t> next_main_body;
  put_vint(next_main_body, 3);  // Volume with an explicit volume number.
  put_vint(next_main_body, 1);
  put_header(result, 1, 0, 0, next_main_body);

  put_header(result, 2, 2 | 0x08, block_size - split, file_body);
  result.insert(result.end(), bits.bytes.begin() + split, bits.bytes.end());
  return result;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size > 16384)
    return 0;

  // Preserve the reference harness's exact raw-buffer mapping so the
  // recorded archive remains an effective seed.
  drain_archive(data, size);

  if (size >= 21) {
    std::vector<uint8_t> split_archive = make_split_archive(data, size);
    drain_archive(split_archive.data(), split_archive.size());
  }
  return 0;
}