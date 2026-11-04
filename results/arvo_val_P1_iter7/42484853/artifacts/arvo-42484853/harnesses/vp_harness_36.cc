#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>
#include <libraw.h>

// Little helpers to emit little-endian integers.
static void put16(std::vector<uint8_t> &b, uint16_t v) {
  b.push_back(v & 0xff);
  b.push_back((v >> 8) & 0xff);
}
static void put32(std::vector<uint8_t> &b, uint32_t v) {
  b.push_back(v & 0xff);
  b.push_back((v >> 8) & 0xff);
  b.push_back((v >> 16) & 0xff);
  b.push_back((v >> 24) & 0xff);
}

// IFD entry: tag, type, count, value/offset (all inline into the 12-byte entry)
static void put_entry(std::vector<uint8_t> &b, uint16_t tag, uint16_t type,
                      uint32_t count, uint32_t value) {
  put16(b, tag);
  put16(b, type);
  put32(b, count);
  put32(b, value);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size > 15000000) return 0;
  if (size < 32) return 0;

  // Carve the controlling fields from the fuzz input. These are the fields
  // the root cause says are trusted without bounds checks: the tile value
  // counts and the offsets pointing into/beyond the file buffer.
  // Give libFuzzer the whole range for each -- no clamping.
  const uint8_t *p = data;
  uint32_t tileWidth      = (uint32_t)p[0]  | ((uint32_t)p[1] << 8);
  uint32_t tileLength     = (uint32_t)p[2]  | ((uint32_t)p[3] << 8);
  uint32_t imageWidth     = (uint32_t)p[4]  | ((uint32_t)p[5] << 8);
  uint32_t imageLength    = (uint32_t)p[6]  | ((uint32_t)p[7] << 8);
  uint32_t tileOffCount   = (uint32_t)p[8]  | ((uint32_t)p[9] << 8)
                          | ((uint32_t)p[10] << 16) | ((uint32_t)p[11] << 24);
  uint32_t tileOffValue   = (uint32_t)p[12] | ((uint32_t)p[13] << 8)
                          | ((uint32_t)p[14] << 16) | ((uint32_t)p[15] << 24);
  uint32_t tileCntCount   = (uint32_t)p[16] | ((uint32_t)p[17] << 8)
                          | ((uint32_t)p[18] << 16) | ((uint32_t)p[19] << 24);
  uint32_t tileCntValue   = (uint32_t)p[20] | ((uint32_t)p[21] << 8)
                          | ((uint32_t)p[22] << 16) | ((uint32_t)p[23] << 24);
  uint16_t bitsPerSample  = (uint16_t)p[24] | ((uint16_t)p[25] << 8);
  uint16_t samplesPerPix  = (uint16_t)p[26] | ((uint16_t)p[27] << 8);
  uint16_t compression    = (uint16_t)p[28] | ((uint16_t)p[29] << 8);

  // Remaining bytes become the pixel/payload region the offsets index into.
  const uint8_t *payload = data + 30;
  size_t payload_len = size - 30;

  // Build a little-endian ("II", magic 42) classic TIFF with a tiled layout.
  std::vector<uint8_t> tif;
  tif.reserve(size + 256);

  // Header: byte order II, magic 42, offset to first IFD at byte 8.
  tif.push_back('I');
  tif.push_back('I');
  put16(tif, 42);
  put32(tif, 8); // first IFD offset

  // --- IFD ---
  // Number of directory entries.
  const uint16_t NUM_ENTRIES = 12;
  put16(tif, NUM_ENTRIES);

  // Emit entries. For tags whose values fit in 4 bytes they are inline.
  // ImageWidth (256) LONG
  put_entry(tif, 256, 4, 1, imageWidth);
  // ImageLength (257) LONG
  put_entry(tif, 257, 4, 1, imageLength);
  // BitsPerSample (258) SHORT
  put_entry(tif, 258, 3, 1, bitsPerSample);
  // Compression (259) SHORT
  put_entry(tif, 259, 3, 1, compression);
  // PhotometricInterpretation (262) SHORT (0/1 grayscale, 2 RGB)
  put_entry(tif, 262, 3, 1, 1);
  // SamplesPerPixel (277) SHORT
  put_entry(tif, 277, 3, 1, samplesPerPix);
  // PlanarConfiguration (284) SHORT
  put_entry(tif, 284, 3, 1, 1);
  // --- the tile tags: the site this harness targets (H5) ---
  // TileWidth (322) LONG
  put_entry(tif, 322, 4, 1, tileWidth);
  // TileLength (323) LONG
  put_entry(tif, 323, 4, 1, tileLength);
  // TileOffsets (324) LONG -- count and value fully fuzzer-controlled.
  // The offset points (potentially) past the buffer; count may claim more
  // elements than the file holds -> indexes the array past the mapped buffer.
  put_entry(tif, 324, 4, tileOffCount, tileOffValue);
  // TileByteCounts (325) LONG -- same unchecked count/offset treatment.
  put_entry(tif, 325, 4, tileCntCount, tileCntValue);
  // Make (271) ASCII -- helps some loaders route the file; inline small count.
  put_entry(tif, 271, 2, 4, 0x00004e4b); // "KN\0\0"

  // Next IFD offset = 0 (end of chain).
  put32(tif, 0);

  // Append the fuzzer-owned payload immediately after the IFD. The offsets
  // carved above may land inside here, at its edge, or well beyond it.
  tif.insert(tif.end(), payload, payload + payload_len);

  // --- Drive the real LibRaw public API over the synthetic tiled TIFF. ---
  LibRaw lib_raw;

  int result = lib_raw.open_buffer(
      reinterpret_cast<const void *>(tif.data()), tif.size());
  if (result != LIBRAW_SUCCESS) {
    return 0;
  }

  // Route 1 (new route not in the covered set): exercise the thumbnail
  // extraction path, which re-enters the TIFF/strip/tile metadata machinery
  // through a different public entry point than unpack()/dcraw_process().
  lib_raw.unpack_thumb();

  // Route 2: main unpack path -- this is where tiled strip/tile offset/count
  // arrays get walked using the file-controlled counts.
  result = lib_raw.unpack();
  if (result != LIBRAW_SUCCESS) {
    return 0;
  }

  // raw2image builds the image buffer from the decoded raw data; keep driving
  // the parsed tiled state deeper.
  lib_raw.raw2image();

  return 0;
}