#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>
#include <unistd.h>

#include "archive.h"
#include "archive_entry.h"

struct Buffer {
  const uint8_t *buf;
  size_t len;
};

static ssize_t reader_callback(struct archive *a, void *client_data,
                               const void **block) {
  (void)a;
  Buffer *buffer = reinterpret_cast<Buffer *>(client_data);
  *block = buffer->buf;
  ssize_t len = (ssize_t)buffer->len;
  buffer->len = 0;
  return len;
}

/* --- helpers to write little-endian fields --- */
static void put16(std::vector<uint8_t>& v, uint16_t x) {
  v.push_back((uint8_t)(x & 0xff));
  v.push_back((uint8_t)((x >> 8) & 0xff));
}
static void put32(std::vector<uint8_t>& v, uint32_t x) {
  v.push_back((uint8_t)(x & 0xff));
  v.push_back((uint8_t)((x >> 8) & 0xff));
  v.push_back((uint8_t)((x >> 16) & 0xff));
  v.push_back((uint8_t)((x >> 24) & 0xff));
}

/*
 * Build a minimal MSCF (CAB) container whose CFDATA/entry sizes are carved
 * from the fuzz bytes without clamping. This drives cab_read_ahead_cfdata /
 * cab_read_data with mismatched uncompressed vs. remaining sizes, exercising
 * the same "trust the size field from the file" assumption as the rar5 window.
 *
 * Layout references (libarchive archive_read_support_format_cab.c):
 *   CFHEADER: "MSCF", reserved(4)=0, cbCabinet(4), reserved(4)=0,
 *             coffFiles(4), reserved(4)=0, versionMinor(1), versionMajor(1),
 *             cFolders(2), cFiles(2), flags(2), setID(2), iCabinet(2)
 *   CFFOLDER: coffCabStart(4), cCFData(2), typeCompress(2)
 *   CFFILE:   cbFile(4), uoffFolderStart(4), iFolder(2), date(2), time(2),
 *             attribs(2), szName(asciiz)
 *   CFDATA:   checksum(4), cbData(2), cbUncomp(2), [data...]
 */
static std::vector<uint8_t> build_cab(const uint8_t *data, size_t size) {
  std::vector<uint8_t> cab;

  /* Carve controlling fields from the first bytes (full range, no clamp). */
  uint16_t cbData   = (size >= 2) ? (uint16_t)(data[0] | (data[1] << 8)) : 4;
  uint16_t cbUncomp = (size >= 4) ? (uint16_t)(data[2] | (data[3] << 8)) : 0xFFFF;
  uint32_t cbFile   = (size >= 8) ? (uint32_t)(data[4] | (data[5] << 8) |
                                               (data[6] << 16) | (data[7] << 24))
                                  : 0xFFFFFFFFu;
  uint16_t comptype = (size >= 10) ? (uint16_t)(data[8] | (data[9] << 8)) : 0;

  const uint8_t *payload = (size > 10) ? data + 10 : data;
  size_t payload_len     = (size > 10) ? size - 10 : 0;

  /* ---- CFHEADER ---- */
  cab.push_back('M'); cab.push_back('S'); cab.push_back('C'); cab.push_back('F');
  put32(cab, 0);            /* reserved1 */
  put32(cab, 0);            /* cbCabinet (filled later not required by parser) */
  put32(cab, 0);            /* reserved2 */

  /* coffFiles: offset to first CFFILE. We'll compute after building header
     region; header is fixed size 36 bytes, folder is 8 bytes. */
  uint32_t coffFiles = 36 + 8;
  put32(cab, coffFiles);    /* coffFiles */
  put32(cab, 0);            /* reserved3 */
  cab.push_back(3);         /* versionMinor */
  cab.push_back(1);         /* versionMajor */
  put16(cab, 1);            /* cFolders */
  put16(cab, 1);            /* cFiles */
  put16(cab, 0);            /* flags (no reserve/prev/next) */
  put16(cab, 0x1234);       /* setID */
  put16(cab, 0);            /* iCabinet */
  /* header so far: 4 + 4 + 4 + 4 + 4 + 4 + 1 + 1 + 2 + 2 + 2 + 2 + 2 = 36 */

  /* ---- CFFOLDER ---- */
  /* coffCabStart: offset to first CFDATA of this folder. */
  uint32_t cfdata_off = coffFiles /* 44 */ + /* CFFILE size w/ 2-byte name */ (16 + 2);
  put32(cab, cfdata_off);   /* coffCabStart */
  put16(cab, 1);            /* cCFData (number of CFDATA blocks) */
  put16(cab, comptype);     /* typeCompress (0 = NONE normally) */
  /* folder = 8 bytes */

  /* ---- CFFILE ---- */
  put32(cab, cbFile);       /* cbFile (uncompressed size of file) */
  put32(cab, 0);            /* uoffFolderStart */
  put16(cab, 0);            /* iFolder */
  put16(cab, 0);            /* date */
  put16(cab, 0);            /* time */
  put16(cab, 0);            /* attribs (ASCII name) */
  cab.push_back('A');       /* szName */
  cab.push_back(0);         /* NUL terminator */
  /* CFFILE = 16 + 2 = 18 bytes; first CFDATA starts here */

  /* ---- CFDATA ---- */
  put32(cab, 0);            /* csum */
  put16(cab, cbData);       /* cbData (compressed/stored size this block) */
  put16(cab, cbUncomp);     /* cbUncomp (uncompressed size this block) */

  /* Append the raw payload as the CFDATA body. The parser will trust
     cbData/cbUncomp against the actual bytes we provide here. */
  for (size_t i = 0; i < payload_len; ++i)
    cab.push_back(payload[i]);

  return cab;
}

/* Run the CAB route: register the cab format explicitly (a function none of
   the accepted harnesses call) and drive the crafted container through it. */
static void run_cab_route(const uint8_t *data, size_t size) {
  std::vector<uint8_t> cab = build_cab(data, size);

  struct archive *a = archive_read_new();
  if (!a) return;

  archive_read_support_filter_none(a);
  archive_read_support_format_cab(a);

  if (archive_read_open_memory(a, cab.data(), cab.size()) != ARCHIVE_OK) {
    archive_read_free(a);
    return;
  }

  struct archive_entry *entry = NULL;
  int hdr_count = 0;
  while (archive_read_next_header(a, &entry) == ARCHIVE_OK && hdr_count < 8) {
    ++hdr_count;
    const void *b;
    size_t s;
    int64_t off;
    int r;
    int iter = 0;
    while ((r = archive_read_data_block(a, &b, &s, &off)) == ARCHIVE_OK) {
      if (++iter > 64) break;
    }
    if (r == ARCHIVE_FATAL)
      break;
  }

  archive_read_free(a);
}

/* The anchored generic route: identical byte-to-API mapping as the reference
   harness, so the recorded RAR5 PoC still reaches circular_memcpy. */
static void run_generic_route(const uint8_t *data, size_t size) {
  struct archive *a = archive_read_new();
  if (!a) return;

  archive_read_support_filter_all(a);
  archive_read_support_format_all(a);

  Buffer buffer = {data, size};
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

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size == 0)
    return 0;

  /* NEW ROUTE FIRST: drive the fuzz bytes through the CAB (MSCF) decoder,
     exercising cab_read_data / cab_read_ahead_cfdata with mismatched
     cbData/cbUncomp/cbFile sizes carved from the input. This is the H7
     sibling site and is reached before the anchored call, so on a fixed
     build (where the rar5 crash is gone) the fuzzer explores this path. */
  run_cab_route(data, size);

  /* ANCHOR: feed (data, size) to the generic reader exactly as the reference
     harness does, so the recorded RAR5 PoC still reaches the rar5 filter
     path / circular_memcpy. */
  run_generic_route(data, size);

  return 0;
}