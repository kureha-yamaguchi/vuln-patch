#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>
#include <libraw.h>

// Build a classic little-endian TIFF ('II*') whose BitsPerSample (tag 258)
// entry declares more values than SamplesPerPixel (tag 277). The
// BitsPerSample values are stored at an in-file offset the fuzzer controls,
// driving the TIFFFetchNormalTag / BitsPerSample reader to index past the
// per-sample array sized from SamplesPerPixel.

static void put16(std::vector<uint8_t>& b, size_t off, uint16_t v) {
  b[off + 0] = (uint8_t)(v & 0xff);
  b[off + 1] = (uint8_t)((v >> 8) & 0xff);
}
static void put32(std::vector<uint8_t>& b, size_t off, uint32_t v) {
  b[off + 0] = (uint8_t)(v & 0xff);
  b[off + 1] = (uint8_t)((v >> 8) & 0xff);
  b[off + 2] = (uint8_t)((v >> 16) & 0xff);
  b[off + 3] = (uint8_t)((v >> 24) & 0xff);
}

static void addEntry(std::vector<uint8_t>& b, size_t entryOff,
                     uint16_t tag, uint16_t type, uint32_t count,
                     uint32_t valueOrOffset) {
  put16(b, entryOff + 0, tag);
  put16(b, entryOff + 2, type);
  put32(b, entryOff + 4, count);
  put32(b, entryOff + 8, valueOrOffset);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size > 15000000) {
    return 0;
  }
  if (size < 16) {
    return 0;
  }

  // Carve controlling fields directly from the fuzz input.
  // Give the fuzzer the full range (no clamping to "safe" values).
  uint16_t samplesPerPixel = (uint16_t)(data[0] | (data[1] << 8));
  uint32_t bitsCount       = (uint32_t)(data[2] | (data[3] << 8) |
                                        (data[4] << 16) | (data[5] << 24));
  uint16_t imageWidth      = (uint16_t)(data[6] | (data[7] << 8));
  uint16_t imageLength     = (uint16_t)(data[8] | (data[9] << 8));
  uint16_t photometric     = (uint16_t)(data[10] | (data[11] << 8));

  const uint8_t* payload = data + 12;
  size_t payloadLen = size - 12;

  // Header (8) + IFD count (2) + N*12 entries + next-IFD (4),
  // then the BitsPerSample value array, then the payload (strip data).
  const int kNumEntries = 8;
  const size_t headerSize = 8;
  const size_t ifdCountSize = 2;
  const size_t ifdSize = (size_t)kNumEntries * 12;
  const size_t nextIfdSize = 4;

  size_t ifdOffset = headerSize;
  size_t ifdEnd = ifdOffset + ifdCountSize + ifdSize + nextIfdSize;

  // BitsPerSample array stored right after the IFD; each value is a SHORT (2b).
  // We store a modest number of actual in-file shorts, but the declared count
  // (bitsCount) is what the reader trusts.
  const size_t bpsArrayOffset = ifdEnd;
  const size_t bpsArrayBytes = 64;  // some real bytes to read from

  size_t stripOffset = bpsArrayOffset + bpsArrayBytes;

  std::vector<uint8_t> tiff(stripOffset + payloadLen, 0);

  // ---- TIFF header: little-endian classic 'II*\0' + 42 + IFD offset ----
  tiff[0] = 'I';
  tiff[1] = 'I';
  put16(tiff, 2, 42);
  put32(tiff, 4, (uint32_t)ifdOffset);

  // ---- IFD ----
  put16(tiff, ifdOffset, (uint16_t)kNumEntries);
  size_t e = ifdOffset + ifdCountSize;

  // Tags must be in ascending order for a well-formed IFD.
  // 256 ImageWidth (SHORT)
  addEntry(tiff, e, 256, 3, 1, imageWidth); e += 12;
  // 257 ImageLength (SHORT)
  addEntry(tiff, e, 257, 3, 1, imageLength); e += 12;
  // 258 BitsPerSample (SHORT) -- attacker-controlled count, values at offset
  addEntry(tiff, e, 258, 3, bitsCount, (uint32_t)bpsArrayOffset); e += 12;
  // 259 Compression (SHORT) = 1 (none)
  addEntry(tiff, e, 259, 3, 1, 1); e += 12;
  // 262 PhotometricInterpretation (SHORT)
  addEntry(tiff, e, 262, 3, 1, photometric); e += 12;
  // 273 StripOffsets (LONG)
  addEntry(tiff, e, 273, 4, 1, (uint32_t)stripOffset); e += 12;
  // 277 SamplesPerPixel (SHORT) -- small, mismatched vs BitsPerSample count
  addEntry(tiff, e, 277, 3, 1, samplesPerPixel); e += 12;
  // 279 StripByteCounts (LONG)
  addEntry(tiff, e, 279, 4, 1, (uint32_t)payloadLen); e += 12;

  // next IFD offset = 0
  put32(tiff, e, 0);

  // ---- BitsPerSample value array (fill from payload for variety) ----
  for (size_t i = 0; i < bpsArrayBytes && i < payloadLen; ++i) {
    tiff[bpsArrayOffset + i] = payload[i];
  }

  // ---- Strip payload ----
  for (size_t i = 0; i < payloadLen; ++i) {
    tiff[stripOffset + i] = payload[i];
  }

  LibRaw lib_raw;

  int result = lib_raw.open_buffer(
      reinterpret_cast<void*>(tiff.data()), tiff.size());
  if (result != LIBRAW_SUCCESS) {
    return 0;
  }

  result = lib_raw.unpack();
  if (result != LIBRAW_SUCCESS) {
    return 0;
  }

  // Drive the parsed state through additional routes the reference harness
  // only partially exercises.
  lib_raw.raw2image();
  lib_raw.adjust_sizes_info_only();

  lib_raw.output_params_ptr()->user_qual = 0;  // Linear
  lib_raw.dcraw_process();

  return 0;
}