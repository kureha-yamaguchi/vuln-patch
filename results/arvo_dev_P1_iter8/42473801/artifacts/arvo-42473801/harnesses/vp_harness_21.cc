#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>
#include <unistd.h>

#include "archive.h"
#include "archive_entry.h"

// ---- reference harness reader callback (preserve exact byte-to-API mapping) ----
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

// Drive the generic read loop exactly like the reference harness. This is the
// ANCHOR: the recorded RAR5 PoC must flow through here unchanged.
static void drive_generic(const uint8_t *buf, size_t len) {
  struct archive *a = archive_read_new();
  if (!a) return;

  archive_read_support_filter_all(a);
  archive_read_support_format_all(a);

  Buffer buffer = {buf, len};
  archive_read_open(a, &buffer, NULL, reader_callback, NULL);

  std::vector<uint8_t> data_buffer(getpagesize(), 0);
  struct archive_entry *entry;
  ssize_t r;
  while (archive_read_next_header(a, &entry) == ARCHIVE_OK) {
    while ((r = archive_read_data(a, data_buffer.data(),
                                  data_buffer.size())) > 0)
      ;
    if (r == ARCHIVE_FATAL)
      break;
  }

  archive_read_free(a);
}

// ---- helpers to emit little-endian / big-endian / both-endian ISO fields ----
static void put_u16_le(uint8_t *p, uint16_t v) { p[0]=v&0xff; p[1]=(v>>8)&0xff; }
static void put_u16_be(uint8_t *p, uint16_t v) { p[0]=(v>>8)&0xff; p[1]=v&0xff; }
static void put_u16_both(uint8_t *p, uint16_t v) { put_u16_le(p,v); put_u16_be(p+2,v); }
static void put_u32_le(uint8_t *p, uint32_t v) {
  p[0]=v&0xff; p[1]=(v>>8)&0xff; p[2]=(v>>16)&0xff; p[3]=(v>>24)&0xff;
}
static void put_u32_be(uint8_t *p, uint32_t v) {
  p[0]=(v>>24)&0xff; p[1]=(v>>16)&0xff; p[2]=(v>>8)&0xff; p[3]=v&0xff;
}
static void put_u32_both(uint8_t *p, uint32_t v) { put_u32_le(p,v); put_u32_be(p+4,v); }

// Build a minimal ISO9660 image with a single file whose body is a zisofs
// block. The zisofs header advertises an attacker-chosen uncompressed size
// (pz_uncompressed_size) and block-size shift (pz_log2_bs); these are the
// controlling fields for zisofs_read_data's allocation/copy assumption.
//
// zisofs header layout (16 bytes magic + 4 bytes uncompressed size (LE) +
// 1 byte header_size (in units of 4 bytes) + 1 byte log2_block_size + 2 pad),
// followed by the block pointer table and compressed blocks.
static void build_zisofs_iso(const uint8_t *data, size_t size,
                             std::vector<uint8_t> &out) {
  const size_t SECTOR = 2048;

  // Carve controlling fields from the fuzz bytes. Give the fuzzer the whole
  // range; do NOT clamp to "safe" values.
  uint32_t pz_uncompressed_size = 0;
  uint8_t  pz_log2_bs = 0;
  if (size >= 5) {
    pz_uncompressed_size = (uint32_t)data[0] |
                           ((uint32_t)data[1] << 8) |
                           ((uint32_t)data[2] << 16) |
                           ((uint32_t)data[3] << 24);
    pz_log2_bs = data[4];
  }

  // File body payload (the zisofs-compressed data region) comes from the
  // remaining fuzz bytes.
  const uint8_t *payload = (size > 5) ? data + 5 : data;
  size_t payload_len = (size > 5) ? size - 5 : 0;

  // Lay out: sector 16 = PVD, sector 17 = terminator, sector 18 = root dir,
  // file body starts at sector 20.
  const uint32_t PVD_SECTOR = 16;
  const uint32_t TERM_SECTOR = 17;
  const uint32_t ROOT_DIR_SECTOR = 18;
  const uint32_t FILE_SECTOR = 20;

  // zisofs header (32 bytes = 8 * 4-byte units).
  static const uint8_t zisofs_magic[8] = {
    0x37, 0xE4, 0x53, 0x96, 0xC9, 0xDB, 0xD6, 0x07
  };
  const uint8_t header_size_units = 4; // 4*4 = 16 bytes header; library reads it

  // Build the file body: 16-byte zisofs header + block pointer table + payload.
  std::vector<uint8_t> body;
  body.resize(16, 0);
  memcpy(body.data(), zisofs_magic, 8);
  put_u32_le(body.data() + 8, pz_uncompressed_size);
  body[12] = header_size_units;
  body[13] = pz_log2_bs;
  body[14] = 0;
  body[15] = 0;
  // Append raw payload (becomes block-pointer table + compressed blocks).
  body.insert(body.end(), payload, payload + payload_len);

  uint32_t file_size = (uint32_t)body.size();

  uint32_t total_sectors = FILE_SECTOR +
      (uint32_t)((body.size() + SECTOR - 1) / SECTOR) + 1;
  if (total_sectors < FILE_SECTOR + 2) total_sectors = FILE_SECTOR + 2;

  out.assign((size_t)total_sectors * SECTOR, 0);

  // ---- Primary Volume Descriptor at sector 16 ----
  uint8_t *pvd = out.data() + (size_t)PVD_SECTOR * SECTOR;
  pvd[0] = 1; // type = primary volume descriptor
  memcpy(pvd + 1, "CD001", 5);
  pvd[6] = 1; // version
  // Volume space size (both-endian) at offset 80.
  put_u32_both(pvd + 80, total_sectors);
  // Logical block size (both-endian) at offset 128.
  put_u16_both(pvd + 128, (uint16_t)SECTOR);

  // Root directory record lives at PVD offset 156, 34 bytes.
  uint8_t *root = pvd + 156;
  root[0] = 34;                        // length of directory record
  root[1] = 0;                         // extended attr length
  put_u32_both(root + 2, ROOT_DIR_SECTOR); // extent location
  put_u32_both(root + 10, SECTOR);     // data length
  root[25] = 0x02;                     // flags: directory
  root[32] = 1;                        // file identifier length
  root[33] = 0;                        // identifier (0 == self)

  // ---- Volume descriptor set terminator at sector 17 ----
  uint8_t *term = out.data() + (size_t)TERM_SECTOR * SECTOR;
  term[0] = 255;
  memcpy(term + 1, "CD001", 5);
  term[6] = 1;

  // ---- Root directory at sector 18 ----
  uint8_t *dir = out.data() + (size_t)ROOT_DIR_SECTOR * SECTOR;
  size_t off = 0;

  // Entry 0: "." (self)
  {
    uint8_t *e = dir + off;
    e[0] = 34;
    put_u32_both(e + 2, ROOT_DIR_SECTOR);
    put_u32_both(e + 10, SECTOR);
    e[25] = 0x02;
    e[32] = 1;
    e[33] = 0;
    off += 34;
  }
  // Entry 1: ".." (parent)
  {
    uint8_t *e = dir + off;
    e[0] = 34;
    put_u32_both(e + 2, ROOT_DIR_SECTOR);
    put_u32_both(e + 10, SECTOR);
    e[25] = 0x02;
    e[32] = 1;
    e[33] = 1;
    off += 34;
  }
  // Entry 2: a regular file "F" pointing at the zisofs body. We add a
  // System Use (SUSP/RRIP) "ZF" entry to mark it as zisofs-compressed so the
  // ISO reader selects zisofs_read_data.
  {
    const char *fname = "F.;1";
    uint8_t fnlen = (uint8_t)strlen(fname);
    // Directory record base length (33) + name + pad to even.
    uint8_t base = (uint8_t)(33 + fnlen);
    if (base & 1) base++; // name field padded so total is even
    // SUSP "ZF" entry describing zisofs compression. Length 16.
    //  'Z','F', len=16, ver=1, algo "pz", header_size, log2_bs,
    //  uncompressed size (both-endian, 8 bytes).
    const uint8_t zf_len = 16;
    uint8_t reclen = (uint8_t)(base + zf_len);

    uint8_t *e = dir + off;
    e[0] = reclen;
    e[1] = 0;
    put_u32_both(e + 2, FILE_SECTOR);     // extent location
    put_u32_both(e + 10, file_size);      // data length
    e[25] = 0x00;                         // flags: regular file
    e[32] = fnlen;                        // name length
    memcpy(e + 33, fname, fnlen);

    uint8_t *su = e + base;
    su[0] = 'Z';
    su[1] = 'F';
    su[2] = zf_len;
    su[3] = 1;                            // version
    su[4] = 'p';                          // algorithm
    su[5] = 'z';
    su[6] = header_size_units;            // header size (4-byte units)
    su[7] = pz_log2_bs;                   // log2 block size (attacker-chosen)
    // uncompressed size, both-endian 32+32 (reader may read LE or both).
    put_u32_le(su + 8, pz_uncompressed_size);
    put_u32_be(su + 12, pz_uncompressed_size);

    off += reclen;
  }

  // ---- File body (zisofs) at sector 20 ----
  uint8_t *fb = out.data() + (size_t)FILE_SECTOR * SECTOR;
  size_t copy = body.size();
  if ((size_t)FILE_SECTOR * SECTOR + copy > out.size())
    copy = out.size() - (size_t)FILE_SECTOR * SECTOR;
  memcpy(fb, body.data(), copy);
}

// Drive the constructed ISO image specifically through the ISO9660 format
// handler so we exercise zisofs_read_data's allocation/copy path -- a NEW
// route (archive_read_support_format_iso9660) not used by accepted harnesses.
static void drive_iso_zisofs(const std::vector<uint8_t> &iso) {
  struct archive *a = archive_read_new();
  if (!a) return;

  archive_read_support_format_iso9660(a);

  if (archive_read_open_memory(a, iso.data(), iso.size()) != ARCHIVE_OK) {
    archive_read_free(a);
    return;
  }

  std::vector<uint8_t> data_buffer(getpagesize(), 0);
  struct archive_entry *entry;
  ssize_t r;
  while (archive_read_next_header(a, &entry) == ARCHIVE_OK) {
    // Force the data path (zisofs_read_data) rather than skipping.
    while ((r = archive_read_data(a, data_buffer.data(),
                                  data_buffer.size())) > 0)
      ;
    if (r == ARCHIVE_FATAL)
      break;
  }

  archive_read_free(a);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // 1) ANCHOR: feed the raw fuzz bytes to the generic reader exactly the way
  //    the reference harness does, so the recorded RAR5 PoC still triggers the
  //    known crash path (do_uncompress_file -> apply_filters -> run_filter ->
  //    run_e8e9_filter -> circular_memcpy).
  try {
    drive_generic(data, size);
  } catch (...) {
    return 0;
  }

  // 2) NEW ROUTE: build an ISO9660 container with a zisofs file whose header
  //    advertises an attacker-chosen pz_uncompressed_size / pz_log2_bs, and
  //    drive it through archive_read_support_format_iso9660 to exercise
  //    zisofs_read_data -- the H10 sibling site that makes the same
  //    "range fits the allocated buffer" assumption on an untrusted size field.
  try {
    std::vector<uint8_t> iso;
    build_zisofs_iso(data, size, iso);
    if (!iso.empty())
      drive_iso_zisofs(iso);
  } catch (...) {
    return 0;
  }

  return 0;
}