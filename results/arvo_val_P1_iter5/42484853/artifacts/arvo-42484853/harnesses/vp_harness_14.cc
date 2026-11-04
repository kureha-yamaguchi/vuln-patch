#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <stddef.h>
#include <stdint.h>
#include <string>
#include <libraw.h>

// H3: TIFFFetchNormalTag / BitsPerSample reader.
//
// The reference harness feeds (data,size) straight to open_buffer()/unpack().
// We keep that exact byte-to-API mapping as the anchor so the recorded PoC
// still reaches the known crash site, and we EXPLORE around it by also driving
// the same parsed state through raw2image() and dcraw_process() (different
// option paths) and by synthesizing a second, multi-sample TIFF container
// whose BitsPerSample (258) count disagrees with SamplesPerPixel (277) to
// drive the per-sample array read.

static void put16(std::string &s, uint16_t v) {
  s.push_back((char)(v & 0xff));
  s.push_back((char)((v >> 8) & 0xff));
}
static void put32(std::string &s, uint32_t v) {
  s.push_back((char)(v & 0xff));
  s.push_back((char)((v >> 8) & 0xff));
  s.push_back((char)((v >> 16) & 0xff));
  s.push_back((char)((v >> 24) & 0xff));
}

// Little-endian classic TIFF IFD entry.
static void putEntry(std::string &s, uint16_t tag, uint16_t type,
                     uint32_t count, uint32_t value) {
  put16(s, tag);
  put16(s, type);
  put32(s, count);
  put32(s, value);
}

// Build a TIFF whose BitsPerSample count is carved from fuzz bytes, so it may
// disagree with SamplesPerPixel. Values stored at an in-file offset.
static std::string BuildBitsPerSampleTiff(const uint8_t *data, size_t size) {
  // Carve controlling fields from the fuzz input (give the fuzzer full range).
  uint16_t samplesPerPixel = 3;
  uint32_t bpsCount = 8;
  uint32_t imageWidth = 4;
  uint32_t imageLength = 4;
  if (size >= 2)  samplesPerPixel = (uint16_t)(data[0] | (data[1] << 8));
  if (size >= 4)  bpsCount        = (uint32_t)(data[2] | (data[3] << 8));
  if (size >= 6)  imageWidth      = (uint32_t)(data[4] | (data[5] << 8));
  if (size >= 8)  imageLength     = (uint32_t)(data[6] | (data[7] << 8));

  std::string s;
  // Header: II, 42, IFD at offset 8.
  s.push_back('I'); s.push_back('I');
  put16(s, 42);
  put32(s, 8);

  // IFD begins at offset 8.
  const uint16_t nEntries = 10;
  // Entries are 12 bytes each; after the entry block + 4-byte next-IFD we
  // store out-of-line arrays (BitsPerSample values).
  uint32_t ifdSize = 2 + nEntries * 12 + 4;
  uint32_t bpsOffset = 8 + ifdSize;

  put16(s, nEntries);

  // ImageWidth (256), SHORT
  putEntry(s, 256, 3, 1, imageWidth);
  // ImageLength (257), SHORT
  putEntry(s, 257, 3, 1, imageLength);
  // BitsPerSample (258), SHORT, count carved -> stored out of line
  putEntry(s, 258, 3, bpsCount, bpsOffset);
  // Compression (259) = none
  putEntry(s, 259, 3, 1, 1);
  // PhotometricInterpretation (262) = RGB
  putEntry(s, 262, 3, 1, 2);
  // StripOffsets (273)
  putEntry(s, 273, 4, 1, 8 /*arbitrary in-file*/);
  // SamplesPerPixel (277)
  putEntry(s, 277, 3, 1, samplesPerPixel);
  // RowsPerStrip (278)
  putEntry(s, 278, 3, 1, imageLength ? imageLength : 1);
  // StripByteCounts (279)
  putEntry(s, 279, 4, 1, 16);
  // PlanarConfiguration (284) = chunky
  putEntry(s, 284, 3, 1, 1);

  // Next IFD offset = 0
  put32(s, 0);

  // Out-of-line BitsPerSample array. Write a bounded number of SHORT values;
  // the IFD count may claim far more than we write (or more than SPP), which
  // is exactly the mismatch H3 targets.
  uint32_t writeCount = bpsCount;
  if (writeCount > 64) writeCount = 64; // keep container small/fast
  for (uint32_t i = 0; i < writeCount; i++) {
    uint16_t v = 8;
    size_t off = 8 + (size_t)(i & 7);
    if (off + 1 < size) v = (uint16_t)(data[off] | (data[off + 1] << 8));
    put16(s, v);
  }

  // Append remaining fuzz bytes as trailing payload (strip data etc.).
  if (size > 0) s.append(reinterpret_cast<const char *>(data), size);

  return s;
}

static void RunLibRaw(const char *buf, size_t len) {
  LibRaw lib_raw;
  int result = lib_raw.open_buffer(const_cast<char *>(buf), len);
  if (result != LIBRAW_SUCCESS) {
    return;
  }

  result = lib_raw.unpack();
  if (result != LIBRAW_SUCCESS) {
    return;
  }

  // Exercise a sibling path not driven solely by the reference harness.
  lib_raw.raw2image();

  int options[] = {0, 1, 2, 3, 4, 11, 12};
  for (int i = 0; i < (int)(sizeof(options) / sizeof(options[0])); i++) {
    lib_raw.output_params_ptr()->user_qual = options[i];
    result = lib_raw.dcraw_process();
    if (result != LIBRAW_SUCCESS) {
      return;
    }
  }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size > 15000000) {
    return 0;
  }

  // ANCHOR: feed the raw fuzz bytes to the API exactly like the reference
  // harness so the recorded PoC still reaches its known crash site.
  RunLibRaw(reinterpret_cast<const char *>(data), size);

  // EXPLORE (H3): synthesize a multi-sample TIFF whose BitsPerSample count
  // disagrees with SamplesPerPixel, driving the per-sample tag reader.
  std::string tiff = BuildBitsPerSampleTiff(data, size);
  if (tiff.size() <= 15000000) {
    RunLibRaw(tiff.data(), tiff.size());
  }

  return 0;
}