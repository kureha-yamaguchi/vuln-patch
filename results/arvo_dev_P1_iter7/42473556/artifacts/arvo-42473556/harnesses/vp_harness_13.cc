#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <Magick++/Blob.h>
#include <Magick++/Image.h>
#include <MagickWand/MagickWand.h>

#include "utils.cc"

// Build a Cineon (CIN) container skeleton.
// The CIN magick is 0x80 0x2A 0x5F 0xD7 (big-endian "SDPX"-style sentinel).
// ReadCINImage reads a large header of big-endian fields; we fill a fixed
// skeleton and splice the fuzzer-controlled geometry/channel descriptor fields
// into the "image information" section so the allocate-from-one-dimension /
// index-from-another assumption can be violated.
//
// Reference layout used by ImageMagick's cin coder (MSB values):
//   offset 0   : magic (4)         0x802A5FD7
//   offset 4   : image_offset (4)
//   offset 8   : generic_section_length (4)
//   offset 12  : industry_section_length (4)
//   offset 16  : user_section_length (4)
//   offset 20  : file_size (4)
//   offset 24  : version (8 chars)
//   offset 32  : filename (100)
//   offset 132 : create_date (12)
//   offset 144 : create_time (12)
//   offset 156 : reserved (36)
//   offset 192 : image_info header starts
//                orientation(1), number_channels(1), reserved(2)
//                then per-channel descriptors, each 32 bytes:
//                  designator[2], bits_per_pixel(1), reserved(1),
//                  pixels_per_line(4), lines_per_image(4), ...
//
// We don't need byte-perfect correctness; we need the coder to reach its
// pixel-filling loop with attacker-chosen width/height/bit-depth so that the
// scanline buffer sized from one field is indexed via another.

static void put_be32(unsigned char *p, uint32_t v) {
  p[0] = (unsigned char)(v >> 24);
  p[1] = (unsigned char)(v >> 16);
  p[2] = (unsigned char)(v >> 8);
  p[3] = (unsigned char)(v);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  static bool initialized = false;
  if (!initialized) {
    MagickCore::MagickWandGenesis();
    initialized = true;
  }

  // Need a few bytes to carve the controlling fields.
  if (size < 16)
    return 0;

  // Carve controlling fields from the front of the fuzz input; give the
  // fuzzer the whole range (no clamping to "safe" values).
  uint32_t width  = (uint32_t)data[0] | ((uint32_t)data[1] << 8) |
                    ((uint32_t)data[2] << 16) | ((uint32_t)data[3] << 24);
  uint32_t height = (uint32_t)data[4] | ((uint32_t)data[5] << 8) |
                    ((uint32_t)data[6] << 16) | ((uint32_t)data[7] << 24);
  uint8_t  bpp0   = data[8];
  uint8_t  bpp1   = data[9];
  uint8_t  bpp2   = data[10];
  uint8_t  nchan  = data[11];

  const uint8_t *payload = data + 12;
  size_t payload_len = size - 12;

  // Total header region we construct: 1024 bytes is a conventional CIN header
  // size; use a generous fixed skeleton then append payload as raw image data.
  const size_t kHeader = 1024;
  size_t total = kHeader + payload_len;

  unsigned char *buf = (unsigned char *)malloc(total);
  if (buf == NULL)
    return 0;
  memset(buf, 0, kHeader);

  // CIN magic (big-endian).
  buf[0] = 0x80; buf[1] = 0x2A; buf[2] = 0x5F; buf[3] = 0xD7;

  // image_offset -> start of pixel data (our header size).
  put_be32(buf + 4, (uint32_t)kHeader);
  // generic / industry / user section lengths.
  put_be32(buf + 8, 1024);
  put_be32(buf + 12, 0);
  put_be32(buf + 16, 0);
  // file_size
  put_be32(buf + 20, (uint32_t)total);

  // version string.
  memcpy(buf + 24, "V4.5", 4);

  // --- image information section at offset 192 ---
  size_t ii = 192;
  buf[ii + 0] = 0;                 // orientation
  buf[ii + 1] = (unsigned char)nchan; // number of channels (attacker controlled)
  // channels start at ii+4; each descriptor 32 bytes in ImageMagick's reader.
  size_t ch = ii + 4;

  // Channel 0 descriptor.
  buf[ch + 0] = 0;                 // designator byte_0
  buf[ch + 1] = 0;                 // designator byte_1
  buf[ch + 2] = bpp0;              // bits per pixel (attacker controlled)
  buf[ch + 3] = 0;                 // reserved
  put_be32(buf + ch + 4, width);   // pixels_per_line
  put_be32(buf + ch + 8, height);  // lines_per_image

  // Channel 1 descriptor.
  size_t ch1 = ch + 32;
  buf[ch1 + 2] = bpp1;
  put_be32(buf + ch1 + 4, width);
  put_be32(buf + ch1 + 8, height);

  // Channel 2 descriptor.
  size_t ch2 = ch + 64;
  buf[ch2 + 2] = bpp2;
  put_be32(buf + ch2 + 4, width);
  put_be32(buf + ch2 + 8, height);

  // Append raw payload after header as the pixel data region.
  memcpy(buf + kHeader, payload, payload_len);

  // Drive via the MagickWand C public API (MagickReadImageBlob) — a public
  // entry point not used by the accepted harnesses. This routes:
  //   MagickReadImageBlob -> BlobToImage -> ReadImage -> ReadCINImage
  MagickCore::MagickWand *wand = MagickCore::NewMagickWand();
  if (wand != NULL) {
    // Hint the format so SetImageInfo selects the CIN coder even if the
    // in-blob magic detection is ambiguous.
    MagickCore::MagickSetFormat(wand, "CIN");
    MagickCore::MagickReadImageBlob(wand, buf, total);
    wand = MagickCore::DestroyMagickWand(wand);
  }

  free(buf);
  return 0;
}

#include "travis.cc"