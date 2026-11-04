#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

#include "archive.h"
#include "archive_entry.h"

// In-memory reader using the single-shot callback pattern from the reference harness.
struct Buffer {
  const uint8_t *buf;
  size_t len;
};

static ssize_t reader_callback(struct archive *a, void *client_data,
                               const void **block) {
  Buffer *buffer = reinterpret_cast<Buffer *>(client_data);
  *block = buffer->buf;
  ssize_t len = (ssize_t)buffer->len;
  buffer->len = 0;
  return len;
}

// ISO9660 constants
static const int SECTOR = 2048;

static void put_both16(uint8_t *p, uint16_t v) {
  p[0] = v & 0xff; p[1] = (v >> 8) & 0xff;
  p[2] = (v >> 8) & 0xff; p[3] = v & 0xff;
}
static void put_both32(uint8_t *p, uint32_t v) {
  // little-endian then big-endian
  p[0] = v & 0xff; p[1] = (v >> 8) & 0xff;
  p[2] = (v >> 16) & 0xff; p[3] = (v >> 24) & 0xff;
  p[4] = (v >> 24) & 0xff; p[5] = (v >> 16) & 0xff;
  p[6] = (v >> 8) & 0xff; p[7] = v & 0xff;
}
static void put_le32(uint8_t *p, uint32_t v) {
  p[0] = v & 0xff; p[1] = (v >> 8) & 0xff;
  p[2] = (v >> 16) & 0xff; p[3] = (v >> 24) & 0xff;
}

// Build a directory record for a single file with a System Use area carrying
// an RRIP "ZF" (zisofs) field. The ZF field layout:
//   'Z','F', length(1), version(1), algorithm[2] ("pz"),
//   header_size(1) [units of 4 bytes], log2_block_size(1),
//   uncompressed_size (7.3.3 both-byte-order, 8 bytes)
static size_t build_dir_record(uint8_t *out, uint32_t file_extent,
                               uint32_t file_size, uint8_t name_byte,
                               uint8_t pz_log2_bs, uint32_t pz_uncompressed_lo,
                               uint32_t pz_uncompressed_hi) {
  // name length 1, name byte
  uint8_t name_len = 1;
  // base record is 33 bytes + name_len, padded to even
  size_t base = 33 + name_len;
  if (base & 1) base++;

  // System Use "ZF" entry = 16 bytes
  // 'Z','F' + len(16) + ver(1) + 'p','z' + hdr_size(4) + log2 + both(8)
  size_t zf_len = 16;

  size_t total = base + zf_len;
  if (total & 1) total++;
  if (total > 254) total = 254; // length field is one byte

  memset(out, 0, total);
  out[0] = (uint8_t)total;                 // length of directory record
  out[1] = 0;                              // ext attr length
  put_both32(&out[2], file_extent);        // extent location
  put_both32(&out[10], file_size);         // data length
  // recording date/time (7 bytes) [18..24] leave zero
  out[25] = 0;                             // file flags (regular file)
  out[26] = 0;                             // interleave gap
  out[27] = 0;
  put_both16(&out[28], 1);                 // volume sequence number
  out[32] = name_len;                      // length of file identifier
  out[33] = name_byte;                     // file identifier

  // System Use area begins at base
  uint8_t *su = out + base;
  su[0] = 'Z';
  su[1] = 'F';
  su[2] = 16;                              // length of ZF entry
  su[3] = 1;                               // version
  su[4] = 'p';
  su[5] = 'z';
  su[6] = 1;                               // header size in 4-byte units
  su[7] = pz_log2_bs;                      // log2(block size) -- FUZZER CONTROLLED
  // uncompressed size: 7.3.3 both-byte-order, 8 bytes (le32 then be32)
  // We only populate the low 32 bits meaningfully; put le then be.
  su[8]  = pz_uncompressed_lo & 0xff;
  su[9]  = (pz_uncompressed_lo >> 8) & 0xff;
  su[10] = (pz_uncompressed_lo >> 16) & 0xff;
  su[11] = (pz_uncompressed_lo >> 24) & 0xff;
  su[12] = (pz_uncompressed_lo >> 24) & 0xff;
  su[13] = (pz_uncompressed_lo >> 16) & 0xff;
  su[14] = (pz_uncompressed_lo >> 8) & 0xff;
  su[15] = pz_uncompressed_lo & 0xff;

  (void)pz_uncompressed_hi;
  return total;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // --- Primary anchored route: feed (data,size) to the generic reader so the
  // recorded RAR5 PoC still reaches its own site via rar5 format support. ---
  {
    struct archive *a = archive_read_new();
    if (a) {
      archive_read_support_filter_all(a);
      archive_read_support_format_all(a);
      Buffer buffer = {data, size};
      if (archive_read_open(a, &buffer, NULL, reader_callback, NULL) ==
          ARCHIVE_OK) {
        struct archive_entry *entry;
        std::vector<uint8_t> db(65536, 0);
        int count = 0;
        while (archive_read_next_header(a, &entry) == ARCHIVE_OK &&
               count++ < 64) {
          ssize_t r;
          while ((r = archive_read_data(a, db.data(), db.size())) > 0)
            ;
          if (r == ARCHIVE_FATAL) break;
        }
      }
      archive_read_free(a);
    }
  }

  // --- NEW ROUTE (H8): synthesise an ISO9660 container with a zisofs file.
  // The fuzzer owns pz_log2_bs and pz_uncompressed_size, which size the
  // block_pointers and uncompressed_buffer allocations inside
  // zisofs_read_data(). We give libFuzzer the whole range on those fields. ---

  // Carve controlling fields from the fuzz bytes. Minimum a few bytes.
  if (size < 8) return 0;

  uint8_t pz_log2_bs = data[0];                 // FUZZER-CONTROLLED (unclamped)
  uint32_t pz_uncompressed_lo =
      (uint32_t)data[1] | ((uint32_t)data[2] << 8) |
      ((uint32_t)data[3] << 16) | ((uint32_t)data[4] << 24); // FUZZER-CONTROLLED
  uint32_t pz_uncompressed_hi =
      (uint32_t)data[5] | ((uint32_t)data[6] << 8);
  uint32_t file_size_field = (uint32_t)data[7];
  if (file_size_field == 0) file_size_field = SECTOR;

  // Layout of the synthetic ISO image (sectors of 2048 bytes):
  //   sector 0..15 : system area (zeros)
  //   sector 16    : Primary Volume Descriptor (PVD)
  //   sector 17    : Volume Descriptor Set Terminator
  //   sector 18    : root directory extent (contains dir records)
  //   sector 19    : file data (zisofs body; header + block pointers)
  const uint32_t pvd_sector = 16;
  const uint32_t term_sector = 17;
  const uint32_t root_dir_sector = 18;
  const uint32_t file_data_sector = 19;
  const uint32_t total_sectors = 20;

  size_t image_size = (size_t)total_sectors * SECTOR;
  std::vector<uint8_t> img(image_size, 0);

  // --- Primary Volume Descriptor at sector 16 ---
  uint8_t *pvd = &img[(size_t)pvd_sector * SECTOR];
  pvd[0] = 1;                       // type = primary volume descriptor
  memcpy(&pvd[1], "CD001", 5);      // standard identifier
  pvd[6] = 1;                       // version
  // logical block size (offset 128, both-byte-order 16)
  put_both16(&pvd[128], SECTOR);
  // volume space size (offset 80, both-byte-order 32)
  put_both32(&pvd[80], total_sectors);
  // path table size (offset 132) both-byte-order 32 -> 0
  put_both32(&pvd[132], 0);

  // Root directory record lives inside PVD at offset 156, 34 bytes.
  uint8_t *rootrec = &pvd[156];
  rootrec[0] = 34;                           // length
  rootrec[1] = 0;                            // ext attr len
  put_both32(&rootrec[2], root_dir_sector);  // extent
  put_both32(&rootrec[10], SECTOR);          // data length (one sector)
  rootrec[25] = 0x02;                        // flags: directory
  put_both16(&rootrec[28], 1);               // volume seq number
  rootrec[32] = 1;                           // name length
  rootrec[33] = 0;                           // name "\0" = self

  // --- Volume Descriptor Set Terminator at sector 17 ---
  uint8_t *term = &img[(size_t)term_sector * SECTOR];
  term[0] = 255;                   // type = terminator
  memcpy(&term[1], "CD001", 5);
  term[6] = 1;

  // --- Root directory extent at sector 18 ---
  uint8_t *dir = &img[(size_t)root_dir_sector * SECTOR];
  size_t off = 0;

  // "." entry (self)
  {
    uint8_t rec[34];
    memset(rec, 0, sizeof(rec));
    rec[0] = 34;
    put_both32(&rec[2], root_dir_sector);
    put_both32(&rec[10], SECTOR);
    rec[25] = 0x02;
    put_both16(&rec[28], 1);
    rec[32] = 1;
    rec[33] = 0;
    memcpy(dir + off, rec, 34);
    off += 34;
  }
  // ".." entry (parent)
  {
    uint8_t rec[34];
    memset(rec, 0, sizeof(rec));
    rec[0] = 34;
    put_both32(&rec[2], root_dir_sector);
    put_both32(&rec[10], SECTOR);
    rec[25] = 0x02;
    put_both16(&rec[28], 1);
    rec[32] = 1;
    rec[33] = 1;
    memcpy(dir + off, rec, 34);
    off += 34;
  }
  // zisofs file entry with ZF System Use record
  {
    uint8_t rec[260];
    size_t rl = build_dir_record(rec, file_data_sector, file_size_field,
                                 'F', pz_log2_bs, pz_uncompressed_lo,
                                 pz_uncompressed_hi);
    if (off + rl <= (size_t)SECTOR) {
      memcpy(dir + off, rec, rl);
      off += rl;
    }
  }

  // --- File data at sector 19: zisofs body ---
  // The zisofs magic header is 8 bytes; followed by uncompressed_size (le32),
  // header_size (1, in 4-byte units) and log2_block_size (1). But since our
  // RRIP ZF record already supplies pz_* to the entry, the format handler's
  // zisofs_read_data is what consumes the body. We place a zisofs magic +
  // then let the rest of the sector be arbitrary (optionally fuzz-filled).
  {
    uint8_t *fdat = &img[(size_t)file_data_sector * SECTOR];
    // zisofs magic signature
    static const uint8_t zmagic[8] = {0x37, 0xE4, 0x53, 0x96,
                                      0xC9, 0xDB, 0xD6, 0x07};
    memcpy(fdat, zmagic, 8);
    put_le32(&fdat[8], pz_uncompressed_lo);     // uncompressed size
    fdat[12] = 4;                               // header size (4-byte units)
    fdat[13] = pz_log2_bs;                      // log2 block size (fuzzed)
    // Fill remaining body bytes from fuzz payload so block pointers / data
    // past the header vary under mutation.
    size_t body_off = 16;
    size_t payload_off = 8; // we've consumed first 8 fuzz bytes above
    while (body_off < (size_t)SECTOR && payload_off < size) {
      fdat[body_off++] = data[payload_off++];
    }
  }

  // Drive the ISO9660 reader explicitly (NEW public entry point:
  // archive_read_support_format_iso9660), reaching zisofs_read_data.
  {
    struct archive *a = archive_read_new();
    if (a) {
      archive_read_support_filter_none(a);
      archive_read_support_format_iso9660(a);
      if (archive_read_open_memory(a, img.data(), img.size()) == ARCHIVE_OK) {
        struct archive_entry *entry;
        std::vector<uint8_t> db(65536, 0);
        int count = 0;
        while (archive_read_next_header(a, &entry) == ARCHIVE_OK &&
               count++ < 16) {
          ssize_t r;
          while ((r = archive_read_data(a, db.data(), db.size())) > 0)
            ;
          if (r == ARCHIVE_FATAL) break;
        }
      }
      archive_read_free(a);
    }
  }

  return 0;
}