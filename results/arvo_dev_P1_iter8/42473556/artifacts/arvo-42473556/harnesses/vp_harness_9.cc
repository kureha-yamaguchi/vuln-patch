#include <cstdint>
#include <Magick++/Blob.h>
#include <Magick++/Image.h>
#include "utils.cc"
#include "travis.cc"

#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

// Little-endian writers for building a BMP (BITMAPINFOHEADER) container.
static void put16(std::vector<uint8_t> &v, uint16_t x) {
  v.push_back((uint8_t)(x & 0xff));
  v.push_back((uint8_t)((x >> 8) & 0xff));
}
static void put32(std::vector<uint8_t> &v, uint32_t x) {
  v.push_back((uint8_t)(x & 0xff));
  v.push_back((uint8_t)((x >> 8) & 0xff));
  v.push_back((uint8_t)((x >> 16) & 0xff));
  v.push_back((uint8_t)((x >> 24) & 0xff));
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // We need enough bytes to carve the controlling header fields. The fuzzer
  // owns width/height/bitcount/compression; the remaining bytes become the
  // (deliberately possibly-truncated) pixel array that drives the overread
  // when declared geometry exceeds the data actually supplied.
  //
  // Carve layout:
  //   [0..3]  width   (int32 LE)
  //   [4..7]  height  (int32 LE)
  //   [8..9]  bitcount(uint16 LE)
  //   [10..13] compression (uint32 LE)
  //   [14..]  raw pixel payload
  if (size < 14)
    return 0;

  const uint32_t width = (uint32_t)data[0] | ((uint32_t)data[1] << 8) |
                         ((uint32_t)data[2] << 16) | ((uint32_t)data[3] << 24);
  const uint32_t height = (uint32_t)data[4] | ((uint32_t)data[5] << 8) |
                          ((uint32_t)data[6] << 16) | ((uint32_t)data[7] << 24);
  const uint16_t bitcount = (uint16_t)((uint32_t)data[8] | ((uint32_t)data[9] << 8));
  const uint32_t compression =
      (uint32_t)data[10] | ((uint32_t)data[11] << 8) |
      ((uint32_t)data[12] << 16) | ((uint32_t)data[13] << 24);

  const uint8_t *payload = data + 14;
  const size_t payload_len = size - 14;

  // Build the BMP container: BITMAPFILEHEADER (14 bytes) + BITMAPINFOHEADER
  // (40 bytes) + payload. We deliberately do NOT make the declared geometry
  // consistent with the payload length -- the fuzzer picks width/height/
  // bitcount so declared rows*cols can far exceed the supplied pixel bytes,
  // exercising the same "trust the header geometry against the pixel buffer"
  // assumption as the JP2 tile-copy loop (root cause).
  std::vector<uint8_t> bmp;
  bmp.reserve(54 + payload_len);

  const uint32_t header_bytes = 14 + 40;          // file header + info header
  const uint32_t pixel_offset = header_bytes;     // pixel data follows header

  // BITMAPFILEHEADER
  bmp.push_back('B');
  bmp.push_back('M');
  put32(bmp, (uint32_t)(header_bytes + payload_len)); // bfSize (untrusted-ish)
  put16(bmp, 0);                                       // bfReserved1
  put16(bmp, 0);                                       // bfReserved2
  put32(bmp, pixel_offset);                            // bfOffBits

  // BITMAPINFOHEADER (40 bytes)
  put32(bmp, 40);           // biSize -> selects BITMAPINFOHEADER dialect
  put32(bmp, width);        // biWidth   (fuzzer-controlled, unclamped)
  put32(bmp, height);       // biHeight  (fuzzer-controlled, unclamped)
  put16(bmp, 1);            // biPlanes
  put16(bmp, bitcount);     // biBitCount(fuzzer-controlled, unclamped)
  put32(bmp, compression);  // biCompression (fuzzer-controlled)
  put32(bmp, (uint32_t)payload_len); // biSizeImage (may lie vs geometry)
  put32(bmp, 0);            // biXPelsPerMeter
  put32(bmp, 0);            // biYPelsPerMeter
  put32(bmp, 0);            // biClrUsed
  put32(bmp, 0);            // biClrImportant

  // Pixel array (possibly truncated relative to declared geometry).
  bmp.insert(bmp.end(), payload, payload + payload_len);

  // Drive through the C++ public entry point Magick::Image::read(const Blob&),
  // which is NOT exercised by any accepted harness. This routes
  //   Image::read -> BlobToImage -> ReadImage -> ReadBMPImage
  // i.e. the parallel site H7, where header-declared dimensions index a
  // pixel buffer sized by the same (potentially inconsistent) fields.
  try {
    const Magick::Blob blob(bmp.data(), bmp.size());
    Magick::Image image;
    image.read(blob);

    // Exercise a little downstream work on the decoded geometry so the fixed
    // build keeps running past the anchored site and the fuzzer can explore.
    (void)image.columns();
    (void)image.rows();
  } catch (Magick::Exception &) {
    return 0;
  } catch (...) {
    return 0;
  }
  return 0;
}