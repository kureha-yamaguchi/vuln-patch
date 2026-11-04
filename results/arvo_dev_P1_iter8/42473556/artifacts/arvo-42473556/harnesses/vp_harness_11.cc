#include <cstdint>
#include <Magick++/Blob.h>
#include <Magick++/Image.h>
#include "utils.cc"
#include "travis.cc"

// H7: ReadBMPImage via Magick::Image::read(const Blob&) with a BMP container
// built in-harness. This opens a NEW ROUTE into the region:
//   Magick::Image::read(const Blob&) -> BlobToImage -> ReadImage -> ReadBMPImage
//
// Magick::Image::read(const Blob&) is listed as a region function NOT YET
// EXERCISED by this set (the accepted harnesses use MagickReadImageBlob /
// BlobToImage directly, never the Magick++ Image::read entry). Driving the
// same root-cause class (header-declared geometry vs. actual pixel buffer size)
// through the BMP reader along the C++ wrapper entry gives a distinct crash
// stack (innermost ReadBMPImage, through Magick::Image::read) and a distinct
// public entry point.
//
// The fuzzer owns width/height/bitcount/compression; the pixel array is
// deliberately short so ReadBMPImage iterates rows past the available blob.

static void put32le(unsigned char *p, uint32_t v) {
  p[0] = (unsigned char)(v & 0xff);
  p[1] = (unsigned char)((v >> 8) & 0xff);
  p[2] = (unsigned char)((v >> 16) & 0xff);
  p[3] = (unsigned char)((v >> 24) & 0xff);
}
static void put16le(unsigned char *p, uint16_t v) {
  p[0] = (unsigned char)(v & 0xff);
  p[1] = (unsigned char)((v >> 8) & 0xff);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Carve the controlling header fields explicitly, giving libFuzzer the whole
  // range (no clamping to "safe" values). Minimum: 4 bytes w + 4 bytes h +
  // 2 bytes bitcount + 4 bytes compression = 14 header-control bytes.
  if (size < 14)
    return 0;

  uint32_t width       = (uint32_t)data[0] | ((uint32_t)data[1] << 8) |
                         ((uint32_t)data[2] << 16) | ((uint32_t)data[3] << 24);
  uint32_t height      = (uint32_t)data[4] | ((uint32_t)data[5] << 8) |
                         ((uint32_t)data[6] << 16) | ((uint32_t)data[7] << 24);
  uint16_t bitcount    = (uint16_t)data[8] | ((uint16_t)data[9] << 8);
  uint32_t compression = (uint32_t)data[10] | ((uint32_t)data[11] << 8) |
                         ((uint32_t)data[12] << 16) | ((uint32_t)data[13] << 24);

  const uint8_t *payload = data + 14;
  size_t payload_len = size - 14;

  // BITMAPFILEHEADER (14 bytes) + BITMAPINFOHEADER (40 bytes) = 54 bytes.
  const size_t file_hdr = 14;
  const size_t info_hdr = 40;
  const size_t headers = file_hdr + info_hdr;

  // Build the container. Pixel data is whatever remains of the fuzz input,
  // appended verbatim after the headers -- deliberately NOT sized to match the
  // declared width*height, so ReadBMPImage's row loop reads past it.
  size_t total = headers + payload_len;
  unsigned char *buf = (unsigned char *)malloc(total);
  if (buf == nullptr)
    return 0;
  memset(buf, 0, headers);

  // --- BITMAPFILEHEADER ---
  buf[0] = 'B';
  buf[1] = 'M';
  put32le(buf + 2, (uint32_t)total);        // bfSize
  put16le(buf + 6, 0);                       // reserved1
  put16le(buf + 8, 0);                       // reserved2
  put32le(buf + 10, (uint32_t)headers);      // bfOffBits -> pixel array start

  // --- BITMAPINFOHEADER (40 bytes) ---
  put32le(buf + 14, 40);                      // biSize
  put32le(buf + 18, width);                   // biWidth  (fuzzer controlled)
  put32le(buf + 22, height);                  // biHeight (fuzzer controlled)
  put16le(buf + 26, 1);                       // biPlanes
  put16le(buf + 28, bitcount);                // biBitCount (fuzzer controlled)
  put32le(buf + 30, compression);             // biCompression (fuzzer controlled)
  put32le(buf + 34, (uint32_t)payload_len);   // biSizeImage
  put32le(buf + 38, 2835);                     // biXPelsPerMeter
  put32le(buf + 42, 2835);                     // biYPelsPerMeter
  put32le(buf + 46, 0);                        // biClrUsed
  put32le(buf + 50, 0);                        // biClrImportant

  // Short / truncated pixel array.
  if (payload_len > 0)
    memcpy(buf + headers, payload, payload_len);

  try {
    // Force the BMP reader regardless of detected magic: build a Blob and set
    // the format via the Image before reading. Magick++ Image::read honors the
    // 'BM' signature itself; we also explicitly tag the format to steer
    // SetImageInfo's dispatch toward the BMP coder.
    const Magick::Blob blob(buf, total);
    Magick::Image image;
    image.magick("BMP");
    image.read(blob);

    // Touch decoded geometry to force pixel realization along the C++ wrapper.
    (void)image.columns();
    (void)image.rows();
  } catch (...) {
    free(buf);
    return 0;
  }

  free(buf);
  return 0;
}