#include <stddef.h>
#include <stdint.h>
#include <vector>
#include "archive.h"

namespace {

void PutVint(std::vector<uint8_t>& out, uint64_t value) {
  do {
    uint8_t byte = static_cast<uint8_t>(value & 0x7f);
    value >>= 7;
    out.push_back(static_cast<uint8_t>(byte | (value ? 0x80 : 0)));
  } while (value);
}

uint32_t HeaderCrc(const std::vector<uint8_t>& bytes) {
  uint32_t crc = 0xffffffffU;
  for (uint8_t byte : bytes) {
    crc ^= byte;
    for (unsigned bit = 0; bit < 8; ++bit)
      crc = (crc >> 1) ^ ((crc & 1) ? 0xedb88320U : 0);
  }
  return ~crc;
}

void PutHeader(std::vector<uint8_t>& archive,
               const std::vector<uint8_t>& body) {
  std::vector<uint8_t> covered;
  PutVint(covered, body.size());
  covered.insert(covered.end(), body.begin(), body.end());

  const uint32_t crc = HeaderCrc(covered);
  for (unsigned shift = 0; shift < 32; shift += 8)
    archive.push_back(static_cast<uint8_t>(crc >> shift));
  archive.insert(archive.end(), covered.begin(), covered.end());
}

std::vector<uint8_t> MakeCompressedMember(const uint8_t* data, size_t size) {
  static const uint8_t kRar5Signature[] = {
      0x52, 0x61, 0x72, 0x21, 0x1a, 0x07, 0x01, 0x00
  };
  std::vector<uint8_t> archive(kRar5Signature,
                               kRar5Signature + sizeof(kRar5Signature));

  // Main header: type, base flags, archive flags.
  PutHeader(archive, {1, 0, 0});

  // Keep the declared block length, final-bit position, and compressed
  // stream independent. In particular, do not shorten a declared block
  // merely because the supplied physical stream is shorter.
  const bool two_byte_size = (data[11] & 0x40) != 0;
  const uint8_t flags = static_cast<uint8_t>(
      0x80 | (two_byte_size ? 0x40 : 0) | (data[10] & 7));
  const uint8_t size_low = data[8];
  const uint8_t size_high = two_byte_size ? data[9] : 0;

  std::vector<uint8_t> packed;
  packed.push_back(static_cast<uint8_t>(
      0x5a ^ flags ^ size_low ^ size_high));
  packed.push_back(flags);
  packed.push_back(size_low);
  if (two_byte_size)
    packed.push_back(size_high);

  // The stream supplies the Huffman-table encoding followed by compressed
  // symbols. These trailing bytes also let mutations change distance codes
  // and the one-to-three distance extra bits without rewriting the headers.
  packed.insert(packed.end(), data + 12, data + size);

  std::vector<uint8_t> file;
  PutVint(file, 2);              // File header.
  PutVint(file, 2);              // Data area present.
  PutVint(file, packed.size());
  PutVint(file, 0);              // File flags.
  PutVint(file, 4096);           // Unpacked size.
  PutVint(file, 0);              // Attributes.
  PutVint(file, 5 | (1 << 7));   // RAR5 compression, method 1.
  PutVint(file, 0);              // Host OS.
  PutVint(file, 1);              // Name length.
  file.push_back('x');
  PutHeader(archive, file);
  archive.insert(archive.end(), packed.begin(), packed.end());
  return archive;
}

void ReadMember(const uint8_t* bytes, size_t length) {
  struct archive* a = archive_read_new();
  if (!a)
    return;

  archive_read_support_filter_all(a);
  archive_read_support_format_all(a);

  if (archive_read_open_memory(a, bytes, length) == ARCHIVE_OK) {
    std::vector<uint8_t> output(4096);
    struct archive_entry* entry = nullptr;

    for (unsigned headers = 0; headers < 8; ++headers) {
      const int status = archive_read_next_header(a, &entry);
      if (status == ARCHIVE_EOF || status == ARCHIVE_FATAL)
        break;
      if (status == ARCHIVE_RETRY)
        continue;
      if (status < ARCHIVE_OK)
        break;

      for (unsigned reads = 0; reads < 64; ++reads) {
        if (archive_read_data(a, output.data(), output.size()) <= 0)
          break;
      }
    }
  }

  archive_read_free(a);
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size > 8192)
    return 0;

  // Exercise the explicitly constructed distance/extra-bit variant first.
  if (size >= 14) {
    std::vector<uint8_t> member = MakeCompressedMember(data, size);
    ReadMember(member.data(), member.size());
  }

  // Preserve the recorded seed's exact bytes and length for the anchored
  // route; archive_read_open_memory does not translate either one.
  ReadMember(data, size);
  return 0;
}