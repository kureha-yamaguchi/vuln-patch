#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <libraw.h>

// H3: BigTIFF directory reader (version 43 branch).
//
// The reference harness feeds (data, size) verbatim to LibRaw::open_buffer and
// then drives unpack()/dcraw_process(). The recorded PoC is a little-endian
// classic TIFF (II*\0) that the reference harness crashes on immediately.
//
// We MUST preserve that byte-to-API mapping so the seeded PoC still triggers
// the known crash on the vulnerable build. So on the FIRST pass we hand the raw
// (data,size) straight to open_buffer exactly like the reference harness.
//
// To open the NEW route (BigTIFF 64-bit directory parser) we additionally build
// a BigTIFF container in-harness: II + magic 43 + offset-size 8, a 64-bit IFD
// offset, and an entry whose 8-byte count/value fields are carved from the
// fuzz bytes WITHOUT clamping. We feed that synthesized buffer to a second
// LibRaw instance so the 64-bit directory reader is exercised with
// fuzzer-controlled count/offset fields that can violate the in-buffer
// assumption.

static void drive(const uint8_t *buf, size_t len) {
  LibRaw lib_raw;
  int result = lib_raw.open_buffer(
      const_cast<char *>(reinterpret_cast<const char *>(buf)), len);
  if (result != LIBRAW_SUCCESS)
    return;

  result = lib_raw.unpack();
  if (result != LIBRAW_SUCCESS)
    return;

  static const int options[] = {0, 1, 2, 3, 4, 11, 12};
  for (size_t i = 0; i < sizeof(options) / sizeof(options[0]); i++) {
    lib_raw.output_params_ptr()->user_qual = options[i];
    result = lib_raw.dcraw_process();
    if (result != LIBRAW_SUCCESS)
      return;
  }
}

static inline void put16le(uint8_t *p, uint16_t v) {
  p[0] = (uint8_t)(v & 0xff);
  p[1] = (uint8_t)((v >> 8) & 0xff);
}
static inline void put32le(uint8_t *p, uint32_t v) {
  p[0] = (uint8_t)(v & 0xff);
  p[1] = (uint8_t)((v >> 8) & 0xff);
  p[2] = (uint8_t)((v >> 16) & 0xff);
  p[3] = (uint8_t)((v >> 24) & 0xff);
}
static inline void put64le(uint8_t *p, uint64_t v) {
  for (int i = 0; i < 8; i++)
    p[i] = (uint8_t)((v >> (8 * i)) & 0xff);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size > 15000000)
    return 0;

  // ---- ANCHOR: feed PoC bytes verbatim, exactly as the reference harness. ----
  drive(data, size);

  // ---- EXPLORE: synthesize a BigTIFF container (II, magic 43, 8-byte offsets)
  //      so the 64-bit directory parser is taken, with fuzzer-owned 64-bit
  //      count/value fields carved from the input.                         ----
  if (size < 32)
    return 0;

  // Carve the controlling fields from fuzz bytes (no clamping).
  uint64_t entry_count = 0;
  memcpy(&entry_count, data, 8);          // 64-bit value count for the tag
  uint64_t value_off = 0;
  memcpy(&value_off, data + 8, 8);        // 64-bit value/offset field
  uint16_t tag = (uint16_t)(data[16] | (data[17] << 8));
  uint16_t ftype = (uint16_t)(data[18] | (data[19] << 8));
  uint16_t ndir = (uint16_t)(data[20] | (data[21] << 8)); // number of entries

  // BigTIFF layout:
  //  0: 'I','I'
  //  2: magic 43 (uint16)
  //  4: bytesize-of-offsets = 8 (uint16)
  //  6: reserved = 0 (uint16)
  //  8: first IFD offset (uint64)
  // IFD at offset 16:
  //   +0: entry count (uint64)
  //   +8: entries, each 20 bytes:
  //         tag(2) type(2) count(8) value/offset(8)
  //   then: next IFD offset (uint64)

  const size_t header = 16;
  const size_t ifd_off = 16;

  // Keep the directory small/bounded so we don't allocate wildly, but let the
  // per-entry count/offset fields be fully fuzzer-controlled.
  uint16_t n_entries = (uint16_t)(ndir % 8) + 1;

  size_t ifd_size = 8 + (size_t)n_entries * 20 + 8;
  // Append the remaining fuzz bytes as a small trailing payload region.
  size_t tail = size - 22;
  if (tail > 4096)
    tail = 4096;

  size_t total = ifd_off + ifd_size + tail;
  uint8_t *tiff = (uint8_t *)malloc(total);
  if (!tiff)
    return 0;
  memset(tiff, 0, total);

  // Header.
  tiff[0] = 'I';
  tiff[1] = 'I';
  put16le(tiff + 2, 43);  // BigTIFF magic
  put16le(tiff + 4, 8);   // offset size
  put16le(tiff + 6, 0);   // reserved
  put64le(tiff + 8, (uint64_t)ifd_off);

  // IFD.
  uint8_t *ifd = tiff + ifd_off;
  put64le(ifd, (uint64_t)n_entries);
  uint8_t *e = ifd + 8;
  for (uint16_t i = 0; i < n_entries; i++) {
    uint16_t t = (uint16_t)(tag + i);
    uint16_t ty = (uint16_t)(ftype == 0 ? 3 : ftype);
    put16le(e + 0, t);
    put16le(e + 2, ty);
    // First entry carries the fully fuzzer-controlled count/offset; subsequent
    // entries reuse carved values with mild variation so several unbounded
    // reads are attempted.
    put64le(e + 4, entry_count + i);
    put64le(e + 12, value_off + (uint64_t)i * 7u);
    e += 20;
  }
  // Next IFD offset = 0 (end).
  put64le(e, 0);

  // Splice trailing fuzz payload after the IFD.
  if (tail)
    memcpy(tiff + ifd_off + ifd_size, data + 22, tail);

  drive(tiff, total);

  free(tiff);
  return 0;
}