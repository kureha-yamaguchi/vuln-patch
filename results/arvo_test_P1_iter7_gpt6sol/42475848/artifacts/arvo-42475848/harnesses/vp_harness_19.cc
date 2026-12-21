#include <stddef.h>
#include <stdint.h>
#include <vector>
#include "archive.h"

static void Append16(std::vector<uint8_t>& out, uint16_t value) {
  out.push_back(static_cast<uint8_t>(value));
  out.push_back(static_cast<uint8_t>(value >> 8));
}

static void Append32(std::vector<uint8_t>& out, uint32_t value) {
  Append16(out, static_cast<uint16_t>(value));
  Append16(out, static_cast<uint16_t>(value >> 16));
}

static uint16_t Read16(const uint8_t* p) {
  return static_cast<uint16_t>(p[0] | (static_cast<uint16_t>(p[1]) << 8));
}

static uint32_t Read32(const uint8_t* p) {
  return static_cast<uint32_t>(p[0]) |
         (static_cast<uint32_t>(p[1]) << 8) |
         (static_cast<uint32_t>(p[2]) << 16) |
         (static_cast<uint32_t>(p[3]) << 24);
}

// Generate RAR4 header checksums; archive parsing remains entirely libarchive's.
static void SetHeaderCRC(std::vector<uint8_t>& out, size_t start,
                         size_t header_size) {
  if (header_size < 7 || header_size > out.size() - start)
    return;

  uint32_t crc = 0xffffffffU;
  for (size_t i = start + 2; i < start + header_size; ++i) {
    crc ^= out[i];
    for (unsigned bit = 0; bit < 8; ++bit)
      crc = (crc >> 1) ^ ((crc & 1) ? 0xedb88320U : 0U);
  }
  crc ^= 0xffffffffU;
  out[start] = static_cast<uint8_t>(crc);
  out[start + 1] = static_cast<uint8_t>(crc >> 8);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size < 18 || size > (1U << 20))
    return 0;

  // These fields retain their full on-disk ranges, including lengths larger
  // than the available header and flags requiring optional header fields.
  const uint16_t claimed_size = Read16(data);
  const uint16_t flags = Read16(data + 2);
  const uint16_t name_size = Read16(data + 4);

  std::vector<uint8_t> rar;
  rar.reserve(size + 80);

  // RAR4 marker and a valid archive header.
  const uint8_t marker[] = {'R', 'a', 'r', '!', 0x1a, 0x07, 0x00};
  rar.insert(rar.end(), marker, marker + sizeof(marker));

  size_t start = rar.size();
  Append16(rar, 0);
  rar.push_back(0x73);  // Archive header.
  Append16(rar, 0);
  Append16(rar, 13);
  for (unsigned i = 0; i < 6; ++i)
    rar.push_back(0);
  SetHeaderCRC(rar, start, 13);

  // A valid, empty stored entry makes the next header an independently
  // reachable RAR4 file-header parse.
  start = rar.size();
  Append16(rar, 0);
  rar.push_back(0x74);
  Append16(rar, 0);
  Append16(rar, 33);
  Append32(rar, 0);
  Append32(rar, 0);
  rar.push_back(3);
  Append32(rar, 0);
  Append32(rar, 0);
  rar.push_back(20);
  rar.push_back(0x30);
  Append16(rar, 1);
  Append32(rar, 0x20);
  rar.push_back('x');
  SetHeaderCRC(rar, start, 33);

  // The second entry puts fuzz-controlled sizes and flags directly in the
  // RAR4 parser's path. Preserve the entire input as its following bytes.
  start = rar.size();
  Append16(rar, 0);
  rar.push_back(0x74);
  Append16(rar, flags);
  Append16(rar, claimed_size);
  Append32(rar, Read32(data + 6));
  Append32(rar, Read32(data + 10));
  rar.push_back(3);
  Append32(rar, Read32(data + 14));
  Append32(rar, 0);
  rar.push_back(20);
  rar.push_back(0x30);
  Append16(rar, name_size);
  Append32(rar, 0x20);
  rar.insert(rar.end(), data, data + size);
  SetHeaderCRC(rar, start, claimed_size);

  start = rar.size();
  Append16(rar, 0);
  rar.push_back(0x7b);  // End-of-archive header.
  Append16(rar, 0);
  Append16(rar, 7);
  SetHeaderCRC(rar, start, 7);

  struct archive* a = archive_read_new();
  if (a == nullptr)
    return 0;

  archive_read_support_filter_none(a);
  archive_read_support_format_rar(a);

  // Unlike the reference callback's single whole-buffer read, this public
  // entry point supplies fragmented memory reads to the RAR4 header parser.
  if (archive_read_open_memory2(a, rar.data(), rar.size(), 1024) == ARCHIVE_OK) {
    struct archive_entry* entry = nullptr;
    for (unsigned i = 0; i < 3; ++i) {
      if (archive_read_next_header(a, &entry) != ARCHIVE_OK)
        break;
    }
  }

  archive_read_free(a);
  return 0;
}