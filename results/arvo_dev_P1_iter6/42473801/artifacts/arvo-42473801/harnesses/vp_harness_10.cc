#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

#include "archive.h"
#include "archive_entry.h"

// H9: zisofs_read_data in archive_read_support_format_iso9660.c
//
// Root cause (shared with the rar5 filter overflow): a decompression reader
// trusts file-declared sizes (pz_uncompressed_size, pz_log2_bs) to size its
// block-pointer and uncompressed-data buffers, then indexes those buffers off
// the same untrusted fields. The same "file-declared sizes bound the buffer
// accesses" assumption that circular_memcpy makes in rar5.
//
// Route (new): archive_read_support_format_iso9660 (NOT used by the accepted
// harnesses, which drive format_all / rar5 / cab). We build an ISO9660 image
// in-harness whose single file entry carries a zisofs header
// (magic + algorithm + header_size + log2_block_size + uncompressed_size),
// splicing the fuzzer-controlled log2_bs / uncompressed_size directly into the
// fields that drive the buffer allocation, then drive archive_read_next_header
// + archive_read_data so the library takes the zisofs branch and reaches
// zisofs_read_data.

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

const size_t SECTOR = 2048;

inline void le16(uint8_t *p, uint16_t v) {
  p[0] = (uint8_t)(v & 0xff);
  p[1] = (uint8_t)((v >> 8) & 0xff);
}

// ISO9660 stores many multibyte numbers in "both-endian" form.
inline void both16(uint8_t *p, uint16_t v) {
  p[0] = (uint8_t)(v & 0xff);
  p[1] = (uint8_t)((v >> 8) & 0xff);
  p[2] = (uint8_t)((v >> 8) & 0xff);
  p[3] = (uint8_t)(v & 0xff);
}

inline void both32(uint8_t *p, uint32_t v) {
  p[0] = (uint8_t)(v & 0xff);
  p[1] = (uint8_t)((v >> 8) & 0xff);
  p[2] = (uint8_t)((v >> 16) & 0xff);
  p[3] = (uint8_t)((v >> 24) & 0xff);
  p[4] = (uint8_t)((v >> 24) & 0xff);
  p[5] = (uint8_t)((v >> 16) & 0xff);
  p[6] = (uint8_t)((v >> 8) & 0xff);
  p[7] = (uint8_t)(v & 0xff);
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Carve the controlling zisofs header fields from the fuzz input.
  // Give libFuzzer the whole range on these; do not clamp to safe values.
  //   byte 0      : pz_log2_bs  (log2 of block size)
  //   bytes 1..4  : pz_uncompressed_size (little-endian here; copied below)
  // Remainder becomes the file body (the compressed zisofs data stream).
  if (size < 5)
    return 0;

  uint8_t log2_bs = data[0];
  uint32_t uncompressed_size =
      (uint32_t)data[1] | ((uint32_t)data[2] << 8) |
      ((uint32_t)data[3] << 16) | ((uint32_t)data[4] << 24);

  const uint8_t *body = data + 5;
  size_t body_len = size - 5;

  // Build an ISO9660 image:
  //   16 empty system-area sectors
  //   sector 16: Primary Volume Descriptor (with root directory record)
  //   sector 17: Volume Descriptor Set Terminator
  //   sector 18: root directory extent with one file entry (zisofs file)
  //   sector 19: the zisofs file body (header + fuzzed payload)
  const uint32_t pvd_lba = 16;
  const uint32_t term_lba = 17;
  const uint32_t root_dir_lba = 18;
  const uint32_t file_lba = 19;

  // zisofs file content: 8-byte magic + 4 header words.
  // Layout per zisofs spec:
  //   0..7   magic: 37 E4 53 96 C9 DB D6 07
  //   8..11  uncompressed size (LE)
  //   12     header_size (in 4-byte units) = 4
  //   13     log2(block_size)
  //   14..15 reserved
  // followed by block pointers + compressed blocks (we let the fuzzer's
  // remainder stand in for those).
  static const uint8_t zisofs_magic[8] = {
      0x37, 0xE4, 0x53, 0x96, 0xC9, 0xDB, 0xD6, 0x07};

  std::vector<uint8_t> file_content;
  file_content.insert(file_content.end(), zisofs_magic, zisofs_magic + 8);
  uint8_t hdr_extra[8];
  hdr_extra[0] = (uint8_t)(uncompressed_size & 0xff);
  hdr_extra[1] = (uint8_t)((uncompressed_size >> 8) & 0xff);
  hdr_extra[2] = (uint8_t)((uncompressed_size >> 16) & 0xff);
  hdr_extra[3] = (uint8_t)((uncompressed_size >> 24) & 0xff);
  hdr_extra[4] = 4;        // header_size in 4-byte units
  hdr_extra[5] = log2_bs;  // fuzzer-controlled log2 block size
  hdr_extra[6] = 0;
  hdr_extra[7] = 0;
  file_content.insert(file_content.end(), hdr_extra, hdr_extra + 8);
  file_content.insert(file_content.end(), body, body + body_len);

  // The directory record declares the on-disk (compressed) file size.
  // Make it span the whole file sector area we provide.
  uint32_t file_size_on_disk = (uint32_t)file_content.size();

  size_t total_sectors = file_lba + 1;
  // Ensure the file body fits in the sectors we allocate for it.
  size_t file_sectors_needed = (file_content.size() + SECTOR - 1) / SECTOR;
  if (file_sectors_needed < 1)
    file_sectors_needed = 1;
  total_sectors = file_lba + file_sectors_needed;

  std::vector<uint8_t> image(total_sectors * SECTOR, 0);

  // --- Primary Volume Descriptor (sector 16) ---
  {
    uint8_t *pvd = image.data() + pvd_lba * SECTOR;
    pvd[0] = 1;                    // type: PVD
    memcpy(pvd + 1, "CD001", 5);   // standard identifier
    pvd[6] = 1;                    // version
    // Logical block size (both-endian) at offset 128.
    both16(pvd + 128, (uint16_t)SECTOR);
    // Volume space size (both-endian) at offset 80.
    both32(pvd + 80, (uint32_t)total_sectors);

    // Root directory record at offset 156, length 34.
    uint8_t *rr = pvd + 156;
    rr[0] = 34;                        // record length
    rr[1] = 0;                         // extended attr length
    both32(rr + 2, root_dir_lba);      // extent location
    both32(rr + 10, (uint32_t)SECTOR); // data length (one sector)
    // date fields (18..24) left zero
    rr[25] = 0x02;                     // flags: directory
    rr[26] = 0;                        // file unit size
    rr[27] = 0;                        // interleave gap
    both16(rr + 28, 1);                // volume sequence number
    rr[32] = 1;                        // file identifier length
    rr[33] = 0;                        // identifier (0 == root)
  }

  // --- Volume Descriptor Set Terminator (sector 17) ---
  {
    uint8_t *term = image.data() + term_lba * SECTOR;
    term[0] = 255;                   // type: terminator
    memcpy(term + 1, "CD001", 5);
    term[6] = 1;
  }

  // --- Root directory extent (sector 18) ---
  {
    uint8_t *dir = image.data() + root_dir_lba * SECTOR;
    size_t off = 0;

    // "." entry
    {
      uint8_t *e = dir + off;
      e[0] = 34;
      both32(e + 2, root_dir_lba);
      both32(e + 10, (uint32_t)SECTOR);
      e[25] = 0x02;
      both16(e + 28, 1);
      e[32] = 1;
      e[33] = 0;
      off += 34;
    }
    // ".." entry
    {
      uint8_t *e = dir + off;
      e[0] = 34;
      both32(e + 2, root_dir_lba);
      both32(e + 10, (uint32_t)SECTOR);
      e[25] = 0x02;
      both16(e + 28, 1);
      e[32] = 1;
      e[33] = 1;
      off += 34;
    }
    // The zisofs file entry.  Name "Z.;1".
    {
      const char *name = "Z.;1";
      size_t namelen = strlen(name);
      size_t reclen = 33 + namelen;
      if (reclen & 1)
        reclen += 1;  // records are even-aligned
      uint8_t *e = dir + off;
      e[0] = (uint8_t)reclen;
      e[1] = 0;
      both32(e + 2, file_lba);                // extent location
      both32(e + 10, file_size_on_disk);      // data length
      e[25] = 0x00;                           // flags: regular file
      e[26] = 0;
      e[27] = 0;
      both16(e + 28, 1);
      e[32] = (uint8_t)namelen;
      memcpy(e + 33, name, namelen);
      off += reclen;
    }
    (void)off;
  }

  // --- File body (sector 19+) ---
  {
    uint8_t *fb = image.data() + file_lba * SECTOR;
    memcpy(fb, file_content.data(), file_content.size());
  }

  // Drive the ISO9660 reader explicitly (new route: not format_all).
  struct archive *a = archive_read_new();
  if (!a)
    return 0;

  archive_read_support_format_iso9660(a);

  Buffer buffer = {image.data(), image.size()};
  if (archive_read_open(a, &buffer, nullptr, reader_callback, nullptr) !=
      ARCHIVE_OK) {
    archive_read_free(a);
    return 0;
  }

  struct archive_entry *entry = nullptr;
  std::vector<uint8_t> out(65536, 0);

  while (archive_read_next_header(a, &entry) == ARCHIVE_OK) {
    // Reading the data of the zisofs entry drives zisofs_read_data, which
    // allocates block_pointers / uncompressed_buffer from the attacker
    // controlled pz_uncompressed_size and pz_log2_bs and then indexes them.
    ssize_t r;
    while ((r = archive_read_data(a, out.data(), out.size())) > 0)
      ;
    if (r == ARCHIVE_FATAL)
      break;
  }

  archive_read_free(a);
  return 0;
}