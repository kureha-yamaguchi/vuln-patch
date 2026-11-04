#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <Magick++/Blob.h>
#include <Magick++/Image.h>

#include "utils.cc"

// H7: ReadBMPImage sibling route.
//
// Root cause under analysis: an image reader trusts header-declared geometry
// (width/height/bitcount) to be consistent with the amount of pixel data
// actually present, then iterates rows*columns copying samples past the end of
// the allocated/available buffer.  BMP makes the same assumption: bytes_per_line
// and length are derived from header fields, and a truncated pixel array drives
// the copy loop past the available blob.
//
// This harness builds a real BMP container (BM signature + BITMAPFILEHEADER +
// BITMAPINFOHEADER) in the harness, splices fuzzer-controlled width/height/
// bitcount/compression into the header, and leaves the pixel array truncated.
// It reaches ReadImage -> ReadBMPImage, a region function no accepted harness
// has exercised, through the Magick++ Image::read public entry point, which is
// also on the 'not yet exercised' list.

static void put_u16le(unsigned char *p, uint16_t v) {
  p[0] = (unsigned char)(v & 0xff);
  p[1] = (unsigned char)((v >> 8) & 0xff);
}

static void put_u32le(unsigned char *p, uint32_t v) {
  p[0] = (unsigned char)(v & 0xff);
  p[1] = (unsigned char)((v >> 8) & 0xff);
  p[2] = (unsigned char)((v >> 16) & 0xff);
  p[3] = (unsigned char)((v >> 24) & 0xff);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Need enough bytes to carve the header-controlling fields.
  // 4 width + 4 height + 2 bitcount + 4 compression = 14 bytes of control data.
  if (size < 14)
    return 0;

  // Carve the geometry/encoding fields straight from the fuzz input; give the
  // fuzzer the whole range (no clamping to "safe" values) so a declared
  // geometry larger than the supplied pixel data overreads the buffer.
  uint32_t width       = (uint32_t)data[0] | ((uint32_t)data[1] << 8) |
                         ((uint32_t)data[2] << 16) | ((uint32_t)data[3] << 24);
  uint32_t height      = (uint32_t)data[4] | ((uint32_t)data[5] << 8) |
                         ((uint32_t)data[6] << 16) | ((uint32_t)data[7] << 24);
  uint16_t bitcount    = (uint16_t)((uint16_t)data[8] | ((uint16_t)data[9] << 8));
  uint32_t compression = (uint32_t)data[10] | ((uint32_t)data[11] << 8) |
                         ((uint32_t)data[12] << 16) | ((uint32_t)data[13] << 24);

  const uint8_t *payload = data + 14;
  size_t payload_len = size - 14;

  // BITMAPFILEHEADER (14 bytes) + BITMAPINFOHEADER (40 bytes) = 54.
  const size_t file_header = 14;
  const size_t info_header = 40;
  const size_t headers = file_header + info_header;

  size_t total = headers + payload_len;
  unsigned char *buf = (unsigned char *)malloc(total ? total : 1);
  if (buf == NULL)
    return 0;

  memset(buf, 0, headers);

  // --- BITMAPFILEHEADER ---
  buf[0] = 'B';
  buf[1] = 'M';
  put_u32le(buf + 2, (uint32_t)total);     // bfSize
  put_u16le(buf + 6, 0);                    // reserved1
  put_u16le(buf + 8, 0);                    // reserved2
  put_u32le(buf + 10, (uint32_t)headers);   // bfOffBits -> pixel array start

  // --- BITMAPINFOHEADER (BITMAPINFOHEADER / Windows V3, size 40) ---
  unsigned char *ih = buf + file_header;
  put_u32le(ih + 0, 40);                     // biSize
  put_u32le(ih + 4, width);                  // biWidth  (fuzzer-controlled)
  put_u32le(ih + 8, height);                 // biHeight (fuzzer-controlled)
  put_u16le(ih + 12, 1);                     // biPlanes
  put_u16le(ih + 14, bitcount);              // biBitCount (fuzzer-controlled)
  put_u32le(ih + 16, compression);           // biCompression (fuzzer-controlled)
  put_u32le(ih + 20, (uint32_t)payload_len); // biSizeImage (deliberately mismatched)
  put_u32le(ih + 24, 2835);                  // biXPelsPerMeter
  put_u32le(ih + 28, 2835);                  // biYPelsPerMeter
  put_u32le(ih + 32, 0);                     // biClrUsed
  put_u32le(ih + 36, 0);                     // biClrImportant

  // Truncated pixel array: whatever the fuzzer supplied, no guarantee it
  // matches the header-declared width*height*bitcount product.
  if (payload_len)
    memcpy(buf + headers, payload, payload_len);

  // Force the BMP reader regardless of the raw signature, so the fuzzer's
  // mutations of the geometry fields keep landing in ReadBMPImage.
  Magick::Blob blob(buf, total);
  Magick::Image image;
  try {
    image.magick("BMP");
    image.read(blob);
  } catch (Magick::Exception &) {
    free(buf);
    return 0;
  } catch (...) {
    free(buf);
    return 0;
  }

  free(buf);
  return 0;
}

#include "travis.cc"