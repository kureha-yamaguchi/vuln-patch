#include <cstdint>
#include <Magick++/Blob.h>
#include <Magick++/Image.h>
#include "utils.cc"

// H5: ReadBMPImage — parallel site to the JP2 geometry-trust root cause.
// Build a minimal BMP (BITMAPINFOHEADER) container in the harness and splice
// the fuzz bytes into the controlling geometry fields (width/height/bpp/
// compression), then drive the bytes into the BMP coder via the public blob
// read path. The BMP coder computes bytes_per_line/length from the header
// width/height/bit-depth and then fills a pixel buffer indexed from the same
// trusted geometry — the same "allocate from one dimension, index from
// another" assumption as the JP2 crash. We leave width/height/bpp/compression
// unclamped so the fuzzer can drive them into inconsistent regions.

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
  // Need enough bytes to carve the controlling fields.
  // Layout we carve from the fuzz input:
  //   [0..3]  width  (u32)   -> BITMAPINFOHEADER biWidth
  //   [4..7]  height (u32)   -> biHeight
  //   [8..9]  bpp    (u16)   -> biBitCount
  //   [10..13]compr  (u32)   -> biCompression
  //   [14..]  pixel body     -> raw payload after the headers
  if (size < 14)
    return 0;

  uint32_t width       = (uint32_t)data[0] | ((uint32_t)data[1] << 8) |
                         ((uint32_t)data[2] << 16) | ((uint32_t)data[3] << 24);
  uint32_t height      = (uint32_t)data[4] | ((uint32_t)data[5] << 8) |
                         ((uint32_t)data[6] << 16) | ((uint32_t)data[7] << 24);
  uint16_t bpp         = (uint16_t)((uint32_t)data[8] | ((uint32_t)data[9] << 8));
  uint32_t compression = (uint32_t)data[10] | ((uint32_t)data[11] << 8) |
                         ((uint32_t)data[12] << 16) | ((uint32_t)data[13] << 24);

  const uint8_t *body = data + 14;
  size_t body_len = size - 14;

  // BITMAPFILEHEADER (14 bytes) + BITMAPINFOHEADER (40 bytes) + body.
  const size_t file_header_size = 14;
  const size_t info_header_size = 40;
  const size_t data_offset = file_header_size + info_header_size;
  const size_t total = data_offset + body_len;

  unsigned char *buf = (unsigned char *)malloc(total);
  if (buf == NULL)
    return 0;

  // --- BITMAPFILEHEADER ---
  buf[0] = 'B';
  buf[1] = 'M';
  put_u32le(buf + 2, (uint32_t)total);     // bfSize
  put_u16le(buf + 6, 0);                    // bfReserved1
  put_u16le(buf + 8, 0);                    // bfReserved2
  put_u32le(buf + 10, (uint32_t)data_offset); // bfOffBits

  // --- BITMAPINFOHEADER ---
  unsigned char *ih = buf + file_header_size;
  put_u32le(ih + 0,  (uint32_t)info_header_size); // biSize = 40
  put_u32le(ih + 4,  width);                       // biWidth  (fuzzer-owned)
  put_u32le(ih + 8,  height);                      // biHeight (fuzzer-owned)
  put_u16le(ih + 12, 1);                           // biPlanes
  put_u16le(ih + 14, bpp);                         // biBitCount (fuzzer-owned)
  put_u32le(ih + 16, compression);                 // biCompression (fuzzer-owned)
  put_u32le(ih + 20, (uint32_t)body_len);          // biSizeImage
  put_u32le(ih + 24, 2835);                        // biXPelsPerMeter
  put_u32le(ih + 28, 2835);                        // biYPelsPerMeter
  put_u32le(ih + 32, 0);                           // biClrUsed
  put_u32le(ih + 36, 0);                           // biClrImportant

  // --- pixel/payload body (raw fuzz bytes) ---
  if (body_len > 0)
    memcpy(buf + data_offset, body, body_len);

  // Drive the synthesized BMP through the public Magick++ blob read path.
  // This opens a new route (the BMP coder, ReadBMPImage) into the same
  // crash region (ReadImage -> coder dispatch) via Image::read(Blob).
  try {
    const Magick::Blob blob(buf, total);
    Magick::Image image;
    image.read(blob);
    // Touch decoded geometry so lazy pixel realization work happens.
    (void)image.columns();
    (void)image.rows();
  } catch (Magick::Exception &) {
    // Library rejected the input; not a finding.
  } catch (std::exception &) {
  }

  free(buf);
  return 0;
}

#include "travis.cc"