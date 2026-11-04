#include <stddef.h>
#include <stdint.h>
#include <vector>
#include "archive.h"

namespace {

void AppendVint(std::vector<uint8_t>& out, uint64_t value) {
  do {
    uint8_t byte = static_cast<uint8_t>(value & 0x7f);
    value >>= 7;
    if (value != 0) byte |= 0x80;
    out.push_back(byte);
  } while (value != 0);
}

uint32_t Crc32(const uint8_t* bytes, size_t length) {
  uint32_t crc = 0xffffffffU;
  for (size_t i = 0; i < length; ++i) {
    crc ^= bytes[i];
    for (unsigned bit = 0; bit < 8; ++bit)
      crc = (crc >> 1) ^ ((crc & 1) ? 0xedb88320U : 0);
  }
  return ~crc;
}

void AppendHeader(std::vector<uint8_t>& archive,
                  const std::vector<uint8_t>& body) {
  std::vector<uint8_t> header;
  AppendVint(header, body.size());
  header.insert(header.end(), body.begin(), body.end());

  const uint32_t crc = Crc32(header.data(), header.size());
  for (unsigned shift = 0; shift < 32; shift += 8)
    archive.push_back(static_cast<uint8_t>(crc >> shift));
  archive.insert(archive.end(), header.begin(), header.end());
}

void AppendVolumeStart(std::vector<uint8_t>& out, uint8_t number) {
  const uint8_t magic[] = {'R', 'a', 'r', '!', 0x1a, 0x07, 0x01, 0x00};
  out.insert(out.end(), magic, magic + sizeof(magic));

  // Main header: volume, with an explicit volume number.
  AppendHeader(out, {1, 0, 3, number});
}

void AppendFileHeader(std::vector<uint8_t>& out, size_t packed_size,
                      bool split_before, bool split_after) {
  std::vector<uint8_t> body;
  body.push_back(2);  // File header.
  AppendVint(body, 2 | (split_before ? 8 : 0) |
                       (split_after ? 16 : 0));
  AppendVint(body, packed_size);
  AppendVint(body, 0);       // File flags.
  AppendVint(body, 4096);    // Unpacked size.
  AppendVint(body, 0x20);    // File attributes.
  AppendVint(body, 0x80);    // RAR5 compression method 1.
  AppendVint(body, 0);       // Host OS.
  AppendVint(body, 1);       // Filename length.
  body.push_back('x');
  AppendHeader(out, body);
}

std::vector<uint8_t> MakeSplitArchive(const uint8_t* data, size_t size) {
  // Exercise both compressed-block size encodings. The one-byte encoding
  // leaves sizes 0, 1 and 2 readily reachable from the supplied seed.
  const bool two_size_bytes = (data[7] & 8) != 0;
  const size_t block_size = data[6] |
      (two_size_bytes ? (size_t(data[10] & 15) << 8) : 0);
  const size_t first_piece =
      block_size == 0 ? 0 : size_t(data[11]) % block_size;

  std::vector<uint8_t> block;
  block.reserve(block_size);
  for (size_t i = 0; i < block_size; ++i)
    block.push_back(data[12 + i % (size - 12)]);

  // The table-present flag is fixed; the final-bit position and the
  // compressed bytes remain fuzz-controlled. The block-header checksum
  // covers the flag and size bytes.
  std::vector<uint8_t> block_header;
  block_header.push_back(static_cast<uint8_t>(
      0x80 | (data[7] & 7) | (two_size_bytes ? 8 : 0)));
  block_header.push_back(static_cast<uint8_t>(block_size));
  if (two_size_bytes)
    block_header.push_back(static_cast<uint8_t>(block_size >> 8));

  std::vector<uint8_t> out;
  AppendVolumeStart(out, 0);
  AppendFileHeader(out, block_header.size() + 1 + first_piece,
                   false, true);
  out.push_back(static_cast<uint8_t>(
      Crc32(block_header.data(), block_header.size())));
  out.insert(out.end(), block_header.begin(), block_header.end());
  out.insert(out.end(), block.begin(), block.begin() + first_piece);

  AppendHeader(out, {5, 0, 1});  // More volumes follow.
  AppendVolumeStart(out, 1);
  AppendFileHeader(out, block_size - first_piece, true, false);
  out.insert(out.end(), block.begin() + first_piece, block.end());
  AppendHeader(out, {5, 0, 0});
  return out;
}

void Drain(const uint8_t* bytes, size_t size, bool chunked,
           size_t read_size) {
  struct archive* a = archive_read_new();
  if (a == nullptr) return;

  archive_read_support_filter_all(a);
  archive_read_support_format_all(a);

  const int opened = chunked
      ? archive_read_open_memory2(a, bytes, size, read_size)
      : archive_read_open_memory(a, bytes, size);
  if (opened == ARCHIVE_OK) {
    uint8_t output[4096];
    struct archive_entry* entry = nullptr;
    for (unsigned header_count = 0; header_count < 4; ++header_count) {
      const int result = archive_read_next_header(a, &entry);
      if (result == ARCHIVE_EOF || result == ARCHIVE_FATAL) break;
      if (result == ARCHIVE_RETRY) continue;

      for (unsigned read_count = 0; read_count < 32; ++read_count) {
        if (archive_read_data(a, output, sizeof(output)) <= 0) break;
      }
    }
  }
  archive_read_free(a);
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size > 65536) return 0;

  if (size > 12) {
    std::vector<uint8_t> split = MakeSplitArchive(data, size);
    Drain(split.data(), split.size(), true, 1 + (data[5] & 31));
  }

  // Keep the recorded input unchanged on the public memory-input route.
  // Varying its read granularity also exercises a distinct source path
  // before the ordinary memory-open anchor.
  const size_t read_size = size == 0 ? 1 : 1 + (data[0] & 31);
  Drain(data, size, true, read_size);
  Drain(data, size, false, 0);
  return 0;
}