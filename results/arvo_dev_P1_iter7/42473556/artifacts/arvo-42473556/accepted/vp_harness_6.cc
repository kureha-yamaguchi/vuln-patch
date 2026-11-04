#include <cstdint>

#include <Magick++/Blob.h>
#include <Magick++/Image.h>

#include "utils.cc"

// H5: ReadBMPImage — parallel geometry-trust coder.
//
// New route: this harness does NOT drive the JP2/J2K path the accepted
// harnesses walked. Instead it synthesises a BITMAPINFOHEADER BMP container
// in-harness so SetImageInfo selects the BMP coder, and lets the fuzzer own
// the width/height/bpp/compression header fields verbatim. ReadBMPImage
// computes bytes_per_line/length from those untrusted header fields and then
// fills the pixel buffer — the same "allocate from one dimension / index from
// another" assumption that overran the JP2 component buffer. Carving the geometry
// fields out of the fuzz input unclamped lets libFuzzer explore header/body
// size mismatches that violate it.
//
// New project entry points vs the JP2 set: this still enters through
// Magick::Image::read(const Blob&) / BlobToImage / ReadImage, but the decoder
// reached is ReadBMPImage (not ReadJP2Image), a distinct region coder no
// accepted harness has exercised. We additionally exercise a different mode by
// reading with a non-empty extract geometry via a second Image with a size set,
// opening the decode-area / geometry-hint branch.

static void put_u16(unsigned char *p, uint16_t v) {
  p[0] = (unsigned char)(v & 0xff);
  p[1] = (unsigned char)((v >> 8) & 0xff);
}

static void put_u32(unsigned char *p, uint32_t v) {
  p[0] = (unsigned char)(v & 0xff);
  p[1] = (unsigned char)((v >> 8) & 0xff);
  p[2] = (unsigned char)((v >> 16) & 0xff);
  p[3] = (unsigned char)((v >> 24) & 0xff);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Need enough fuzz bytes to carve the controlling geometry fields.
  // Layout of carved controls (little-endian):
  //   [0..3]   biWidth   (int32, trusted dimension)
  //   [4..7]   biHeight  (int32, trusted dimension)
  //   [8..9]   biBitCount (uint16, bit depth)
  //   [10..13] biCompression (uint32)
  //   [14..17] bfOffBits data offset (controls where body starts)
  //   [18..]   pixel body (rest of input, length owned by fuzzer)
  const size_t kHeaderControls = 18;
  if (size < kHeaderControls)
    return 0;

  const int32_t  biWidth       = (int32_t) ((uint32_t)data[0] |
                                 ((uint32_t)data[1] << 8) |
                                 ((uint32_t)data[2] << 16) |
                                 ((uint32_t)data[3] << 24));
  const int32_t  biHeight      = (int32_t) ((uint32_t)data[4] |
                                 ((uint32_t)data[5] << 8) |
                                 ((uint32_t)data[6] << 16) |
                                 ((uint32_t)data[7] << 24));
  const uint16_t biBitCount    = (uint16_t)((uint32_t)data[8] |
                                 ((uint32_t)data[9] << 8));
  const uint32_t biCompression = (uint32_t)((uint32_t)data[10] |
                                 ((uint32_t)data[11] << 8) |
                                 ((uint32_t)data[12] << 16) |
                                 ((uint32_t)data[13] << 24));
  const uint32_t bfOffBits     = (uint32_t)((uint32_t)data[14] |
                                 ((uint32_t)data[15] << 8) |
                                 ((uint32_t)data[16] << 16) |
                                 ((uint32_t)data[17] << 24));

  const uint8_t *body = data + kHeaderControls;
  const size_t   body_len = size - kHeaderControls;

  // Standard BMP layout: 14-byte BITMAPFILEHEADER + 40-byte BITMAPINFOHEADER.
  const size_t kFileHeader = 14;
  const size_t kInfoHeader = 40;
  const size_t headers = kFileHeader + kInfoHeader;

  const size_t total = headers + body_len;
  unsigned char *buf = (unsigned char *) malloc(total);
  if (buf == (unsigned char *) NULL)
    return 0;

  // --- BITMAPFILEHEADER ---
  buf[0] = 'B';
  buf[1] = 'M';
  put_u32(buf + 2, (uint32_t) total);     // bfSize
  put_u16(buf + 6, 0);                     // bfReserved1
  put_u16(buf + 8, 0);                     // bfReserved2
  // bfOffBits is fuzzer-owned: lets the body start anywhere, exercising the
  // offset-vs-length assumption the coder makes about where pixels live.
  put_u32(buf + 10, bfOffBits);

  // --- BITMAPINFOHEADER (40 bytes, version 3) ---
  put_u32(buf + 14, (uint32_t) kInfoHeader); // biSize = 40
  put_u32(buf + 18, (uint32_t) biWidth);     // biWidth  (unclamped)
  put_u32(buf + 22, (uint32_t) biHeight);    // biHeight (unclamped)
  put_u16(buf + 26, 1);                      // biPlanes
  put_u16(buf + 28, biBitCount);             // biBitCount (unclamped)
  put_u32(buf + 30, biCompression);          // biCompression (unclamped)
  put_u32(buf + 34, (uint32_t) body_len);    // biSizeImage
  put_u32(buf + 38, 0);                      // biXPelsPerMeter
  put_u32(buf + 42, 0);                      // biYPelsPerMeter
  put_u32(buf + 46, 0);                      // biClrUsed
  put_u32(buf + 50, 0);                      // biClrImportant

  // --- pixel/color-table body: raw fuzz bytes ---
  if (body_len)
    memcpy(buf + headers, body, body_len);

  const Magick::Blob blob(buf, total);

  // Route 1: plain blob read through the BMP coder.
  try {
    Magick::Image image;
    image.read(blob);
  } catch (Magick::Exception &) {
    // decoder rejected input — fine, not a finding.
  } catch (std::exception &) {
  }

  // Route 2: read with an explicit size/extract geometry hint set on the
  // ImageInfo, which drives a different geometry branch (columns/rows non-zero
  // before decode). This exercises the decode-area / geometry-hint mode that
  // the plain read does not, through the same BMP coder.
  try {
    Magick::Image image2;
    // Derive a geometry request from the carved dimensions so the fuzzer can
    // steer a mismatch between the requested extent and the header geometry.
    uint16_t gw = (uint16_t) (biWidth  & 0xffff);
    uint16_t gh = (uint16_t) (biHeight & 0xffff);
    image2.size(Magick::Geometry(gw ? gw : 1, gh ? gh : 1));
    image2.read(blob);
  } catch (Magick::Exception &) {
  } catch (std::exception &) {
  }

  free(buf);
  return 0;
}

#include "travis.cc"