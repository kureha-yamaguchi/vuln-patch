#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <libraw.h>

// H4: strip offset/count array reader (StripOffsets/StripByteCounts handling).
//
// Root cause: the TIFF reader trusts a tag's value-count / offset field
// without validating the referenced array stays inside the mapped file
// buffer, reading an array element past the allocation.
//
// This harness keeps the reference harness's byte-to-API mapping for the
// PoC (pass (data,size) straight to open_buffer), so the seeded PoC still
// reaches the known site. It then EXPLORES a new route: it builds a
// strip-organized classic-TIFF container in the harness, splicing fuzz
// bytes into the StripOffsets(273)/StripByteCounts(279) count and
// value/offset fields, and drives it through open_buffer + unpack so the
// strip array reader walks file-controlled, unbounded counts.

static void run_libraw(const uint8_t *buf, size_t len) {
  if (len > 15000000) return;

  LibRaw lib_raw;
  int result = lib_raw.open_buffer(
      const_cast<char *>(reinterpret_cast<const char *>(buf)), len);
  if (result != LIBRAW_SUCCESS) return;

  // Drive the parsed strip metadata into the pixel unpack path, where
  // strip offset/count arrays are consumed. Do NOT run dcraw_process /
  // the full interpolation + Rollei/other-parser teardown chain that
  // produced unrelated out-of-region crashes.
  lib_raw.unpack();
}

// Write a little-endian 16-bit value.
static void put16(uint8_t *p, uint16_t v) {
  p[0] = (uint8_t)(v & 0xff);
  p[1] = (uint8_t)(v >> 8);
}
// Write a little-endian 32-bit value.
static void put32(uint8_t *p, uint32_t v) {
  p[0] = (uint8_t)(v & 0xff);
  p[1] = (uint8_t)((v >> 8) & 0xff);
  p[2] = (uint8_t)((v >> 16) & 0xff);
  p[3] = (uint8_t)((v >> 24) & 0xff);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // 1) ANCHOR: feed the raw bytes through the exact reference mapping so
  //    the seeded PoC reaches the known site unchanged.
  run_libraw(data, size);

  // 2) EXPLORE: construct a strip-organized classic little-endian TIFF and
  //    splice fuzz-controlled count/offset fields into the strip tags.
  if (size < 16) return 0;

  // Carve controlling fields from the front of the fuzz input; hand the
  // full range to the fuzzer (no clamping to "safe" values).
  uint32_t stripoff_count   = (uint32_t)(data[0] | (data[1] << 8) |
                                         (data[2] << 16) | (data[3] << 24));
  uint32_t stripoff_value   = (uint32_t)(data[4] | (data[5] << 8) |
                                         (data[6] << 16) | (data[7] << 24));
  uint32_t stripcnt_count   = (uint32_t)(data[8] | (data[9] << 8) |
                                         (data[10] << 16) | (data[11] << 24));
  uint32_t stripcnt_value   = (uint32_t)(data[12] | (data[13] << 8) |
                                         (data[14] << 16) | (data[15] << 24));

  const uint8_t *payload = data + 16;
  size_t payload_len = size - 16;

  // IFD with these tags:
  //   ImageWidth(256), ImageLength(257), BitsPerSample(258),
  //   Compression(259), PhotometricInterpretation(262),
  //   StripOffsets(273), RowsPerStrip(278), StripByteCounts(279)
  const uint16_t entry_count = 8;

  const size_t header_size = 8;
  const size_t ifd_size = 2 + entry_count * 12 + 4;
  const size_t container_meta = header_size + ifd_size;

  size_t total = container_meta + payload_len;
  uint8_t *tiff = (uint8_t *)malloc(total);
  if (!tiff) return 0;
  memset(tiff, 0, total);

  // Classic little-endian TIFF header: "II" 42 <ifd offset>
  tiff[0] = 'I';
  tiff[1] = 'I';
  put16(tiff + 2, 42);
  put32(tiff + 4, (uint32_t)header_size); // IFD at offset 8

  uint8_t *ifd = tiff + header_size;
  put16(ifd, entry_count);
  uint8_t *e = ifd + 2;

  auto write_entry = [&](uint16_t tag, uint16_t type, uint32_t count,
                         uint32_t value) {
    put16(e + 0, tag);
    put16(e + 2, type);
    put32(e + 4, count);
    put32(e + 8, value);
    e += 12;
  };

  // type 3 = SHORT, type 4 = LONG
  write_entry(256, 4, 1, 16);                       // ImageWidth
  write_entry(257, 4, 1, 16);                       // ImageLength
  write_entry(258, 3, 1, 8);                        // BitsPerSample
  write_entry(259, 3, 1, 1);                        // Compression = none
  write_entry(262, 3, 1, 1);                        // Photometric = BlackIsZero
  // StripOffsets: fuzzer owns both count and value/offset.
  write_entry(273, 4, stripoff_count, stripoff_value);
  write_entry(278, 4, 1, 1);                        // RowsPerStrip
  // StripByteCounts: fuzzer owns both count and value/offset.
  write_entry(279, 4, stripcnt_count, stripcnt_value);

  // Next IFD offset = 0 (end of chain).
  put32(e, 0);
  e += 4;

  // Append the remaining fuzz bytes as trailing payload (where the strip
  // arrays may be told to point).
  if (payload_len)
    memcpy(tiff + container_meta, payload, payload_len);

  run_libraw(tiff, total);

  free(tiff);
  return 0;
}