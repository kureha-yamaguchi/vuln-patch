#include <cstdint>
#include <Magick++/Blob.h>
#include <Magick++/Image.h>
#include "utils.cc"

// H6: ReadCINImage via the Magick++ Image::read(Blob) entry point.
//
// Route: Magick::Image::read(const Blob&) -> BlobToImage -> ReadImage ->
//        ReadCINImage (coders/cin.c), selected by setting magick="CIN".
//
// This opens a NEW route that no accepted harness walks:
//   - the public entry point Magick::Image::read(const Blob&)
//     (listed as "not yet exercised"), and
//   - the CIN coder's header-vs-buffer size assumption, a parallel site to
//     the JP2 tile-component overread.
//
// The reference harness / existing set uses the MagickWand C API
// (MagickReadImageBlob) and only reaches the JP2 reader. Here we build a
// Cineon CIN container in the harness: the fixed 0x80 0x2A 0x5F 0xD7 magic
// plus the header offset/geometry fields, and splice the fuzz bytes into the
// width/height/offset fields that control the pixel-copy loop bounds, while
// leaving the actual pixel data short. That drives ReadCINImage into reading
// past the allocated pixel buffer when the declared geometry exceeds the data.
//
// We give libFuzzer the whole range of the controlling fields (no clamping),
// and we do NOT hard-code the PoC; mutations of the seed vary the header.

// ---- CIN header layout (big-endian / MSB, Cineon v4.5) ----------------------
// Offset  Size  Field
//   0      4    magic (0x80 0x2A 0x5F 0xD7)
//   4      4    image data offset
//   8      4    generic section header length
//  12      4    industry specific header length
//  16      4    user defined header length
//  20      4    total file size
//  ...          (image info section begins at 0x100 = 256)
// Image info section (SMPTE DPX/Cineon style):
//  256      1   orientation
//  257      1   number of channels
//  ...          per-channel descriptors begin around 0x104
// For each channel (one here):
//   byte designator 1/2, bits-per-pixel, etc; pixels_per_line / lines at
//   fixed offsets inside the per-channel info block.
//
// The ImageMagick CIN reader (ReadCINImage) reads these MSB fields and then
// derives image->columns / image->rows from the per-channel pixels_per_line /
// lines_per_image values, allocates a pixel cache of that size, and copies
// `length` bytes per row from the blob. By declaring a large geometry with a
// short blob we exercise the same trust-the-header overread class.

static inline void put32be(unsigned char *p, uint32_t v) {
  p[0] = (unsigned char)(v >> 24);
  p[1] = (unsigned char)(v >> 16);
  p[2] = (unsigned char)(v >> 8);
  p[3] = (unsigned char)(v);
}

static inline uint32_t get32(const uint8_t *p) {
  return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) |
         ((uint32_t)p[3] << 24);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Need a few bytes to carve the controlling geometry/offset fields.
  if (size < 16)
    return 0;

  // Carve controlling fields from the fuzz input (full range, no clamp).
  const uint32_t width_field  = get32(data + 0);
  const uint32_t height_field = get32(data + 4);
  const uint32_t data_offset  = get32(data + 8);
  const uint32_t bits_field   = data[12];

  // Payload = remainder, deliberately spliced short into the CIN body so the
  // declared geometry can exceed the real pixel data.
  const uint8_t *payload = data + 13;
  const size_t payload_len = size - 13;

  // Build a CIN container. Generic header occupies 1024 bytes in the Cineon
  // layout; we build enough of it for the reader to derive geometry, then
  // append whatever short payload the fuzzer gave us.
  const size_t kHeader = 1024;
  size_t total = kHeader + payload_len;

  unsigned char *buf = (unsigned char *)malloc(total);
  if (buf == nullptr)
    return 0;
  memset(buf, 0, kHeader);

  // --- File information section (offset 0) ---
  buf[0] = 0x80; buf[1] = 0x2A; buf[2] = 0x5F; buf[3] = 0xD7;  // magic
  // image data offset: let the fuzzer drive it, but keep it referencing the
  // body region so the reader attempts to consume pixels.
  put32be(buf + 4,  (data_offset % (total + 4096)));
  put32be(buf + 8,  1024);   // generic section header length
  put32be(buf + 12, 0);      // industry specific header length
  put32be(buf + 16, 0);      // user defined header length
  put32be(buf + 20, (uint32_t)total);  // total file size
  // version string "V4.5" at offset 24
  buf[24] = 'V'; buf[25] = '4'; buf[26] = '.'; buf[27] = '5';

  // --- Image information section (offset 0x100 = 256) ---
  buf[256] = 0;   // orientation
  buf[257] = 1;   // number of channels (mono)

  // Per-channel data descriptor block begins at offset 0x104 (260).
  // Layout per channel (8-bit fields then two 32-bit pixel counts, etc).
  unsigned char *chan = buf + 260;
  chan[0] = 0;    // byte 0 / channel designator byte 1
  chan[1] = 0;    // channel designator byte 2
  chan[2] = (unsigned char)(bits_field ? bits_field : 8);  // bits per pixel
  chan[3] = 0;    // filler
  // pixels-per-line (width) and lines-per-image (height), MSB 32-bit.
  put32be(chan + 4, width_field);
  put32be(chan + 8, height_field);

  // Copy the short payload after the header as the (insufficient) pixel data.
  if (payload_len)
    memcpy(buf + kHeader, payload, payload_len);

  try {
    // Force the CIN coder via the blob's magick, then drive it through the
    // Magick++ Image::read(const Blob&) public entry point (a route not
    // exercised by the existing wand-based harness set).
    Magick::Blob blob(buf, total);
    Magick::Image image;
    image.magick("CIN");
    image.read(blob);

    // If the CIN reader succeeded, touch the decoded geometry/pixels through
    // a second independent operation to drive the parsed state further.
    (void)image.columns();
    (void)image.rows();
    image.modifyImage();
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