#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <libraw.h>

// H3: BigTIFF directory reader (version 43 branch).
//
// Root cause under study: the TIFF reader (used by LibRaw to parse DNG / TIFF-
// based RAW containers) trusts count/offset fields from an IFD entry without
// validating that the referenced data stays inside the mapped file buffer.
//
// This harness keeps the reference harness's byte-to-API mapping exactly
// (open_buffer(data, size), then unpack / dcraw_process), so the recorded PoC
// remains a valid crashing seed. In addition, on a separate carved copy of the
// input, it synthesises a BigTIFF container (II + magic 43, 8-byte offsets) so
// that the 64-bit directory parser branch is taken, splicing the fuzz bytes
// into the 64-bit count / value fields that drive the unchecked array read.

static void drive_libraw(const uint8_t *buf, size_t len) {
  if (len > 15000000) return;

  LibRaw lib_raw;

  int result = lib_raw.open_buffer(
      const_cast<char *>(reinterpret_cast<const char *>(buf)), len);
  if (result != LIBRAW_SUCCESS) return;

  result = lib_raw.unpack();
  if (result != LIBRAW_SUCCESS) return;

  // Single, cheap processing pass (the reference harness looped incorrectly
  // past the end of options[]; we avoid that harness-side bug on purpose).
  lib_raw.output_params_ptr()->user_qual = 0;  // Linear
  lib_raw.dcraw_process();
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size < 16) return 0;

  // ---- Anchor: feed the PoC bytes to the API exactly as the reference does.
  // This preserves the recorded crash path so the seed stays valid.
  drive_libraw(data, size);

  // ---- Explore H3: build a BigTIFF container around the fuzz bytes.
  //
  // BigTIFF classic header layout (little-endian, "II"):
  //   [0..1]  byte order   : 'I' 'I'
  //   [2..3]  version       : 43 (0x002B)
  //   [4..5]  offset size   : 8
  //   [6..7]  reserved      : 0
  //   [8..15] offset to first IFD (8 bytes)
  //
  // BigTIFF IFD:
  //   [n..n+7]   entry count (8 bytes)
  //   then entries, each 20 bytes:
  //     [0..1]   tag
  //     [2..3]   type
  //     [4..11]  count  (8 bytes)
  //     [12..19] value/offset (8 bytes)
  //   then 8-byte next-IFD offset.
  //
  // We carve the fuzzer-controlled count/offset/type/tag fields directly from
  // the input so libFuzzer owns the full range of the unchecked fields.

  // Carve controlling fields from the input (do NOT clamp to safe values).
  auto rd16 = [&](size_t off) -> uint16_t {
    return (uint16_t)(data[off % size] | (data[(off + 1) % size] << 8));
  };
  auto rd64 = [&](size_t off) -> uint64_t {
    uint64_t v = 0;
    for (int i = 0; i < 8; i++)
      v |= (uint64_t)data[(off + i) % size] << (8 * i);
    return v;
  };

  uint16_t tag   = rd16(0);
  uint16_t type  = rd16(2);
  uint64_t count = rd64(4);
  uint64_t value = rd64(12);

  // Build the container; append the remaining fuzz bytes as a payload region
  // so offsets can point into real (but short) backing memory as well as past
  // the end of the buffer.
  const size_t header_sz = 16;
  const size_t ifd_sz    = 8 /*entry count*/ + 20 /*one entry*/ + 8 /*next*/;
  const size_t ifd_off   = header_sz;

  std::string tiff;
  tiff.reserve(header_sz + ifd_sz + size);

  // Header.
  tiff.push_back('I');
  tiff.push_back('I');
  tiff.push_back((char)43);  // version low
  tiff.push_back((char)0);   // version high
  tiff.push_back((char)8);   // offset size low
  tiff.push_back((char)0);   // offset size high
  tiff.push_back((char)0);   // reserved
  tiff.push_back((char)0);   // reserved

  // Offset to first IFD (8 bytes).
  {
    uint64_t o = ifd_off;
    for (int i = 0; i < 8; i++) tiff.push_back((char)((o >> (8 * i)) & 0xff));
  }

  // IFD entry count (8 bytes) = 1.
  {
    uint64_t c = 1;
    for (int i = 0; i < 8; i++) tiff.push_back((char)((c >> (8 * i)) & 0xff));
  }

  // One entry: tag, type, count(8), value/offset(8) — all fuzzer-controlled.
  tiff.push_back((char)(tag & 0xff));
  tiff.push_back((char)((tag >> 8) & 0xff));
  tiff.push_back((char)(type & 0xff));
  tiff.push_back((char)((type >> 8) & 0xff));
  for (int i = 0; i < 8; i++) tiff.push_back((char)((count >> (8 * i)) & 0xff));
  for (int i = 0; i < 8; i++) tiff.push_back((char)((value >> (8 * i)) & 0xff));

  // Next-IFD offset (8 bytes) = 0 (terminate).
  for (int i = 0; i < 8; i++) tiff.push_back((char)0);

  // Append remaining fuzz bytes as payload for any in-bounds offsets.
  tiff.append(reinterpret_cast<const char *>(data), size);

  drive_libraw(reinterpret_cast<const uint8_t *>(tiff.data()), tiff.size());

  return 0;
}