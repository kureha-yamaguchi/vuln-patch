#include <cstdint>
#include <Magick++/Blob.h>
#include <Magick++/Image.h>
#include "utils.cc"

#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

// H6: ReadCINImage — drive a CIN (Kodak Cineon) container through the
// MagickWand public entry point MagickReadImageBlob, a route no accepted
// harness walks (they all go through Magick::Image::read / BlobToImage).
// The CIN coder computes scanline length from header-declared image
// width/height/channel bit-depth and then copies pixels, the same
// "allocate from one field, index from another geometry field" class of bug.

#include <MagickWand/MagickWand.h>

// Store a big-endian 32-bit value.
static void put_be32(unsigned char *p, uint32_t v) {
  p[0] = (unsigned char)(v >> 24);
  p[1] = (unsigned char)(v >> 16);
  p[2] = (unsigned char)(v >> 8);
  p[3] = (unsigned char)(v);
}

static void put_be16(unsigned char *p, uint16_t v) {
  p[0] = (unsigned char)(v >> 8);
  p[1] = (unsigned char)(v);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Initialise the wand environment once.
  static bool initialized = false;
  if (!initialized) {
    MagickWandGenesis();
    initialized = true;
  }

  // Need at least a few bytes to carve the controlling geometry fields.
  if (size < 16)
    return 0;

  // Build a CIN container skeleton large enough for the Cineon generic
  // section header (the coder reads a fixed-size header region). The CIN
  // magic / file-info header is 1024 bytes; we emit that much then splice
  // the fuzz payload after it as the image data.
  const size_t kHeader = 1024;
  size_t total = kHeader + size;
  unsigned char *buf = (unsigned char *)malloc(total);
  if (buf == NULL)
    return 0;
  memset(buf, 0, total);

  // --- File information header ---
  // Offset 0: magic number. ReadCINImage expects the Cineon magic
  // 0x802A5FD7 (big-endian) at offset 0.
  put_be32(buf + 0, 0x802A5FD7U);
  // Offset 4: offset to image data (image_offset).
  put_be32(buf + 4, (uint32_t)kHeader);
  // Offset 8: generic section header length.
  put_be32(buf + 8, 1024);
  // Offset 12: industry specific header length.
  put_be32(buf + 12, 0);
  // Offset 16: user defined header length.
  put_be32(buf + 16, 0);
  // Offset 20: total image file size.
  put_be32(buf + 20, (uint32_t)total);

  // --- Image information header starts at offset 768 in the CIN layout. ---
  // The decoder reads orientation (byte) then number_channels (byte) at the
  // start of this block, then per-channel descriptors. We carve the
  // controlling geometry fields from the fuzz bytes so the fuzzer owns them.
  const size_t img = 768;

  // Orientation (1 byte) + number of channels (1 byte).
  // Give the fuzzer the channel count — a large value drives the per-channel
  // descriptor loop and the geometry/length arithmetic.
  buf[img + 0] = data[0];            // orientation
  buf[img + 1] = data[1];            // number of image elements (channels)

  // First channel descriptor block. The Cineon per-channel structure holds
  // designator bytes, bits-per-pixel, and the pixels-per-line / lines-per-image
  // dimensions. The exact field offsets vary; we scatter the fuzzed geometry
  // bytes into the descriptor region so the width/height/bit-depth fields the
  // coder trusts are fuzzer-controlled and NOT clamped.
  size_t desc = img + 2;
  // designator (channel) + designator (metric)
  buf[desc + 0] = data[2];
  buf[desc + 1] = data[3];
  // bits per pixel
  buf[desc + 2] = data[4];
  // pixels per line (width)  — big-endian 32-bit, carved from fuzz bytes
  put_be32(buf + desc + 4, (uint32_t)((data[5] << 24) | (data[6] << 16) |
                                      (data[7] << 8) | data[8]));
  // lines per image (height) — big-endian 32-bit, carved from fuzz bytes
  put_be32(buf + desc + 8, (uint32_t)((data[9] << 24) | (data[10] << 16) |
                                      (data[11] << 8) | data[12]));

  // Scatter a couple more fuzz-controlled geometry-ish shorts into the
  // image orientation / padding fields so the fuzzer can reach alternative
  // length computations.
  put_be16(buf + img + 100, (uint16_t)((data[13] << 8) | data[14]));
  buf[img + 102] = data[15];

  // Copy the remaining fuzz payload after the header as the image data so
  // the pixel-copy loop reads from an attacker-sized region.
  memcpy(buf + kHeader, data, size);

  // --- Drive it through the MagickWand public API (new route). ---
  MagickWand *wand = NewMagickWand();
  if (wand != NULL) {
    // Force the coder selection to CIN regardless of magic detection quirks.
    MagickSetFormat(wand, "CIN");
    // This calls BlobToImage -> ReadImage -> ReadCINImage internally.
    MagickReadImageBlob(wand, buf, total);
    DestroyMagickWand(wand);
  }

  free(buf);
  return 0;
}

#include "travis.cc"