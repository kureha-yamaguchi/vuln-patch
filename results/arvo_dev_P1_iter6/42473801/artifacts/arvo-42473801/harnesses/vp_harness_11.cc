#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>
#include <unistd.h>

#include "archive.h"
#include "archive_entry.h"

// Reader callback identical in form to the reference harness: hand the whole
// buffer to the library in one shot, then report EOF.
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

// Drive (data,size) through the generic all-format path EXACTLY as the
// reference harness does, so the recorded RAR5 PoC remains a valid seed and
// still reaches the anchored run_e8e9_filter / circular_memcpy crash site.
void run_generic(const uint8_t *data, size_t size) {
  ssize_t r;
  struct archive *a = archive_read_new();
  archive_read_support_filter_all(a);
  archive_read_support_format_all(a);

  Buffer buffer = {data, size};
  archive_read_open(a, &buffer, NULL, reader_callback, NULL);

  std::vector<uint8_t> data_buffer(getpagesize(), 0);
  struct archive_entry *entry;
  while (archive_read_next_header(a, &entry) == ARCHIVE_OK) {
    while ((r = archive_read_data(a, data_buffer.data(),
                                  data_buffer.size())) > 0)
      ;
    if (r == ARCHIVE_FATAL)
      break;
  }
  archive_read_free(a);
}

// ---------------------------------------------------------------------------
// Build a minimal ISO9660 image that carries a zisofs-compressed file whose
// zisofs header fields (pz_uncompressed_size, pz_log2_bs) come straight from
// the fuzz bytes. zisofs detection in libarchive looks for the 8-byte magic
// 37 E4 53 96 C9 DB D6 07 at the start of the file body, followed by a
// little-endian uint32 uncompressed size and a 1-byte log2(block_size).
//
// We assemble: 16 blank sectors, a Primary Volume Descriptor pointing at a
// root directory, a root directory with a single file record, and the file
// body starting with the zisofs magic + attacker-controlled size/log2_bs.
// ---------------------------------------------------------------------------
constexpr size_t SECTOR = 2048;

void put_le16(uint8_t *p, uint16_t v) { p[0] = v & 0xff; p[1] = (v >> 8) & 0xff; }
void put_le32(uint8_t *p, uint32_t v) {
  p[0] = v & 0xff; p[1] = (v >> 8) & 0xff;
  p[2] = (v >> 16) & 0xff; p[3] = (v >> 24) & 0xff;
}
// both-byte-order 16 (LSB then MSB)
void put_733(uint8_t *p, uint32_t v) {
  put_le32(p, v);
  p[4] = (v >> 24) & 0xff; p[5] = (v >> 16) & 0xff;
  p[6] = (v >> 8) & 0xff;  p[7] = v & 0xff;
}
void put_723(uint8_t *p, uint16_t v) {
  put_le16(p, v);
  p[2] = (v >> 8) & 0xff; p[3] = v & 0xff;
}

std::vector<uint8_t> build_zisofs_iso(const uint8_t *data, size_t size) {
  // Layout (sectors):
  //  0..15 : system area (blank)
  //  16    : Primary Volume Descriptor
  //  17    : Volume Descriptor Set Terminator
  //  18    : root directory
  //  19    : file body (zisofs header spliced from fuzz bytes)
  const uint32_t root_lba = 18;
  const uint32_t file_lba = 19;
  const uint32_t total_sectors = 20;

  std::vector<uint8_t> img(total_sectors * SECTOR, 0);

  // ---- carve attacker-controlled zisofs fields from fuzz bytes ----
  // Use the LAST bytes of the fuzz input so the generic PoC path (which keys
  // off leading "Rar!" bytes) is unaffected by our reinterpretation here.
  uint32_t pz_uncompressed_size = 0;
  uint8_t pz_log2_bs = 0;
  if (size >= 5) {
    pz_uncompressed_size = (uint32_t)data[size - 1]
                         | ((uint32_t)data[size - 2] << 8)
                         | ((uint32_t)data[size - 3] << 16)
                         | ((uint32_t)data[size - 4] << 24);
    pz_log2_bs = data[size - 5];
  } else {
    pz_uncompressed_size = 0xFFFFFFFFu;
    pz_log2_bs = 0x1Fu;
  }

  // ---- Primary Volume Descriptor at sector 16 ----
  uint8_t *pvd = &img[16 * SECTOR];
  pvd[0] = 1;                                   // type = PVD
  memcpy(pvd + 1, "CD001", 5);                  // standard id
  pvd[6] = 1;                                   // version
  put_733(pvd + 80, total_sectors);            // volume space size
  put_723(pvd + 120, 1);                        // volume set size
  put_723(pvd + 124, 1);                        // volume sequence number
  put_723(pvd + 128, SECTOR);                   // logical block size

  // Root directory record lives inside the PVD at offset 156, 34 bytes.
  uint8_t *rootrec = pvd + 156;
  rootrec[0] = 34;                              // record length
  put_733(rootrec + 2, root_lba);              // extent LBA
  put_733(rootrec + 10, SECTOR);               // data length (one sector)
  rootrec[25] = 0x02;                           // flags: directory
  put_723(rootrec + 28, 1);                     // volume sequence number
  rootrec[32] = 1;                              // name length
  rootrec[33] = 0;                              // name = "\0" (self)

  // ---- Volume Descriptor Set Terminator at sector 17 ----
  uint8_t *term = &img[17 * SECTOR];
  term[0] = 0xFF;
  memcpy(term + 1, "CD001", 5);
  term[6] = 1;

  // ---- Root directory at sector 18 ----
  uint8_t *rootdir = &img[root_lba * SECTOR];

  // entry 0: "." (self)
  {
    uint8_t *d = rootdir;
    d[0] = 34;
    put_733(d + 2, root_lba);
    put_733(d + 10, SECTOR);
    d[25] = 0x02;
    put_723(d + 28, 1);
    d[32] = 1;
    d[33] = 0;
  }
  // entry 1: ".." (parent)
  {
    uint8_t *d = rootdir + 34;
    d[0] = 34;
    put_733(d + 2, root_lba);
    put_733(d + 10, SECTOR);
    d[25] = 0x02;
    put_723(d + 28, 1);
    d[32] = 1;
    d[33] = 1;
  }
  // entry 2: the zisofs file. The declared file size must be the COMPRESSED
  // (on-disk) size; libarchive reads the zisofs magic from the body and uses
  // pz_uncompressed_size to size its decompression buffers.
  {
    const char *name = "F.";   // ISO9660 identifier "F" with ";1"? keep simple
    const uint8_t fname[] = { 'F', ';', '1' };
    uint8_t namelen = sizeof(fname);
    uint8_t reclen = 33 + namelen;
    if (reclen & 1) reclen++;               // pad to even
    uint8_t *d = rootdir + 68;
    d[0] = reclen;
    put_733(d + 2, file_lba);               // file extent LBA
    put_733(d + 10, SECTOR);                // file data length (compressed)
    d[25] = 0x00;                           // flags: normal file
    put_723(d + 28, 1);                     // volume sequence number
    d[32] = namelen;
    memcpy(d + 33, fname, namelen);
    (void)name;
  }

  // ---- File body at sector 19: zisofs header ----
  uint8_t *body = &img[file_lba * SECTOR];
  static const uint8_t zisofs_magic[8] = {
      0x37, 0xE4, 0x53, 0x96, 0xC9, 0xDB, 0xD6, 0x07 };
  memcpy(body, zisofs_magic, 8);
  put_le32(body + 8, pz_uncompressed_size);   // attacker-chosen size
  body[12] = pz_log2_bs;                       // attacker-chosen log2 bs
  body[13] = 0;                                // header_size field
  body[14] = 0;
  body[15] = 0;
  // Leave the block-pointer table / compressed data region zeroed; the
  // interesting failure is in buffer sizing during zisofs_read_data, driven
  // by pz_uncompressed_size and pz_log2_bs, before real data is consumed.

  return img;
}

// Drive the synthesized zisofs container specifically through the ISO9660
// format reader -> archive_read_data -> zisofs_read_data path.
void run_zisofs(const uint8_t *data, size_t size) {
  std::vector<uint8_t> img = build_zisofs_iso(data, size);

  struct archive *a = archive_read_new();
  // Restrict to ISO9660 so we deterministically enter the zisofs reader,
  // a route none of the accepted (rar5/cab) harnesses take.
  archive_read_support_format_iso9660(a);

  if (archive_read_open_memory(a, img.data(), img.size()) != ARCHIVE_OK) {
    archive_read_free(a);
    return;
  }

  std::vector<uint8_t> out(getpagesize(), 0);
  struct archive_entry *entry;
  while (archive_read_next_header(a, &entry) == ARCHIVE_OK) {
    ssize_t r;
    // Pull data through archive_read_data, which dispatches to
    // zisofs_read_data for a zisofs-compressed entry.
    while ((r = archive_read_data(a, out.data(), out.size())) > 0)
      ;
    if (r == ARCHIVE_FATAL)
      break;
  }

  archive_read_free(a);
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // New route first: synthesize an ISO9660+zisofs image with attacker-chosen
  // pz_uncompressed_size / pz_log2_bs and drive zisofs_read_data. This runs
  // in full on the fixed build, letting the fuzzer explore the zisofs buffer
  // sizing logic (H9) from inside the correct dialect.
  run_zisofs(data, size);

  // Anchor: feed the raw fuzz bytes through the generic all-format reader
  // exactly as the reference harness does, so the recorded RAR5 PoC still
  // reaches run_e8e9_filter / circular_memcpy on the vulnerable build.
  run_generic(data, size);

  return 0;
}