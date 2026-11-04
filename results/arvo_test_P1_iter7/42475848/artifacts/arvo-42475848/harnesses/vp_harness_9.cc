// H6: real_crc32 (ZIP) sibling of the rar5 crc32 over-read root cause.
//
// Root cause under analysis: a CRC region (pointer + length) derived from
// untrusted header/entry fields is handed to crc32() without validating that
// the region stays within the actually-available buffer. In the ZIP reader,
// real_crc32() wraps crc32 and is fed a length derived from the entry's
// uncompressed/compressed size fields. A crafted ZIP with size/CRC fields that
// disagree with the real data drives the same assumption.
//
// Route taken that the accepted set does not take:
//   - build a ZIP container in the harness (PK\x03\x04 local header + central
//     directory + EOCD) with fuzzer-owned size/CRC/method fields;
//   - narrow format support to ZIP (archive_read_support_format_zip) so the
//     ZIP code path, not the generic format-all probing, is exercised;
//   - drive archive_read_data over the entry so the ZIP checksum path
//     (real_crc32 -> crc32) runs with attacker-controlled length.
//
// We do NOT clamp the size/crc fields: the fuzzer owns the full range of the
// local-header and central-directory size words, which is exactly what controls
// the length passed to real_crc32/crc32.

#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>
#include <unistd.h>

#include "archive.h"
#include "archive_entry.h"

// Public declaration for the ZIP-specific format registration (so we take the
// ZIP route directly rather than format-all). This is a public API in
// archive.h; declared here explicitly in case the installed header variant
// differs. It is a real project entry point, not in the accepted-harness list.
extern "C" int archive_read_support_format_zip(struct archive *);

namespace {

struct Buffer {
  const uint8_t *buf;
  size_t len;
};

ssize_t reader_callback(struct archive *a, void *client_data,
                        const void **block) {
  (void)a;
  Buffer *buffer = reinterpret_cast<Buffer *>(client_data);
  *block = buffer->buf;
  ssize_t len = (ssize_t)buffer->len;
  buffer->len = 0;
  return len;
}

inline void put16(std::vector<uint8_t> &v, uint16_t x) {
  v.push_back((uint8_t)(x & 0xff));
  v.push_back((uint8_t)((x >> 8) & 0xff));
}
inline void put32(std::vector<uint8_t> &v, uint32_t x) {
  v.push_back((uint8_t)(x & 0xff));
  v.push_back((uint8_t)((x >> 8) & 0xff));
  v.push_back((uint8_t)((x >> 16) & 0xff));
  v.push_back((uint8_t)((x >> 24) & 0xff));
}

inline uint16_t rd16(const uint8_t *p) {
  return (uint16_t)(p[0] | (p[1] << 8));
}
inline uint32_t rd32(const uint8_t *p) {
  return (uint32_t)(p[0] | (p[1] << 8) | (p[2] << 16) | ((uint32_t)p[3] << 24));
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Carve controlling fields from the front of the fuzz input.
  // Layout of the control header we consume (all little-endian / bytes):
  //   [0..1]  method        (0 = store, 8 = deflate are the interesting ones)
  //   [2..3]  gpflags
  //   [4..7]  crc32         (nonzero enables the CRC verification path)
  //   [8..11] compressed_size     (controls bytes consumed / claimed)
  //   [12..15] uncompressed_size  (controls real_crc32 length)
  //   [16]    name length (0..31)
  //   rest -> file data body
  const size_t kHdr = 17;
  if (size < kHdr)
    return 0;

  uint16_t method = rd16(data + 0);
  uint16_t gpflags = rd16(data + 2);
  uint32_t crc = rd32(data + 4);
  uint32_t comp_size = rd32(data + 8);
  uint32_t uncomp_size = rd32(data + 12);
  uint8_t name_len = (uint8_t)(data[16] & 0x1f);

  const uint8_t *body = data + kHdr;
  size_t body_len = size - kHdr;

  // Build the file name from the body so the fuzzer controls it too, but keep
  // it small and non-empty.
  std::vector<uint8_t> name;
  for (uint8_t i = 0; i < name_len && i < body_len; ++i)
    name.push_back(body[i] ? body[i] : (uint8_t)('a' + (i & 7)));
  if (name.empty())
    name.push_back('f');
  size_t consumed = name.size();
  const uint8_t *payload = body + (consumed <= body_len ? consumed : body_len);
  size_t payload_len =
      (consumed <= body_len) ? (body_len - consumed) : 0;

  // Assemble the ZIP container.
  std::vector<uint8_t> zip;
  zip.reserve(size + 128);

  // ---- Local file header ----
  const uint32_t local_hdr_off = 0;
  put32(zip, 0x04034b50);           // PK\x03\x04
  put16(zip, 20);                   // version needed
  put16(zip, gpflags);              // general purpose flags
  put16(zip, method);               // compression method (fuzzer owned)
  put16(zip, 0);                    // mod time
  put16(zip, 0);                    // mod date
  put32(zip, crc);                  // CRC-32 (fuzzer owned; nonzero -> verify)
  put32(zip, comp_size);            // compressed size (fuzzer owned)
  put32(zip, uncomp_size);          // uncompressed size (fuzzer owned)
  put16(zip, (uint16_t)name.size());// file name length
  put16(zip, 0);                    // extra field length
  zip.insert(zip.end(), name.begin(), name.end());

  // ---- File data body (raw fuzz payload) ----
  const uint32_t data_off = (uint32_t)zip.size();
  zip.insert(zip.end(), payload, payload + payload_len);
  (void)data_off;

  // ---- Central directory header ----
  const uint32_t cd_off = (uint32_t)zip.size();
  put32(zip, 0x02014b50);           // central dir signature
  put16(zip, 20);                   // version made by
  put16(zip, 20);                   // version needed
  put16(zip, gpflags);              // flags
  put16(zip, method);               // method
  put16(zip, 0);                    // mod time
  put16(zip, 0);                    // mod date
  put32(zip, crc);                  // CRC-32 (fuzzer owned)
  put32(zip, comp_size);            // compressed size (fuzzer owned)
  put32(zip, uncomp_size);          // uncompressed size (fuzzer owned)
  put16(zip, (uint16_t)name.size());// file name length
  put16(zip, 0);                    // extra field length
  put16(zip, 0);                    // comment length
  put16(zip, 0);                    // disk number start
  put16(zip, 0);                    // internal attrs
  put32(zip, 0);                    // external attrs
  put32(zip, local_hdr_off);        // relative offset of local header
  zip.insert(zip.end(), name.begin(), name.end());

  const uint32_t cd_size = (uint32_t)zip.size() - cd_off;

  // ---- End of central directory record ----
  put32(zip, 0x06054b50);           // EOCD signature
  put16(zip, 0);                    // disk number
  put16(zip, 0);                    // disk with CD
  put16(zip, 1);                    // entries on this disk
  put16(zip, 1);                    // total entries
  put32(zip, cd_size);              // size of central directory
  put32(zip, cd_off);               // offset of central directory
  put16(zip, 0);                    // comment length

  // Drive the ZIP reader. Narrow to the ZIP format to take the ZIP route.
  struct archive *a = archive_read_new();
  if (!a)
    return 0;

  archive_read_support_filter_all(a);
  archive_read_support_format_zip(a);

  Buffer buffer = {zip.data(), zip.size()};
  if (archive_read_open(a, &buffer, nullptr, reader_callback, nullptr) !=
      ARCHIVE_OK) {
    archive_read_free(a);
    return 0;
  }

  std::vector<uint8_t> out(getpagesize(), 0);
  struct archive_entry *entry = nullptr;
  int hdr_ret;
  int entries = 0;
  while ((hdr_ret = archive_read_next_header(a, &entry)) == ARCHIVE_OK) {
    // Exercise the entry data path: this drives the ZIP decompression and the
    // real_crc32 -> crc32 verification over the attacker-controlled length.
    la_ssize_t r;
    while ((r = archive_read_data(a, out.data(), out.size())) > 0)
      ;
    if (r == ARCHIVE_FATAL)
      break;
    if (++entries > 8)
      break;
  }

  archive_read_free(a);
  return 0;
}