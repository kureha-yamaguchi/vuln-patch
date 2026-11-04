#include <cstdint>

#include <Magick++/Blob.h>
#include <Magick++/Image.h>

#include "utils.cc"

// H6: ReadCINImage — drive a Cineon (CIN) container through the Magick++
// blob reader so the CIN coder is selected instead of the JP2 coder.
// This opens a NEW route: the CIN decoder shares the root-cause pattern
// (buffer sized from one header field, pixel loop indexed from a different
// geometry field). The fuzzer owns the CIN header dimension / channel
// descriptor fields so it can drive geometry/length mismatches.
//
// The CIN format is big-endian. The magick is 0x802A5FD7 at offset 0.
// The CIN file header (SPDX / Cineon image file) layout we populate:
//   [0]   magic (4 bytes, big-endian 0x802A5FD7)
//   [4]   image offset (4 bytes BE) - where pixel data begins
//   [8]   generic header length
//   [12]  industry header length
//   [16]  user header length
//   [20]  file size
//   [24]  version "V4.5" (8 bytes)
//   [32]  filename (100 bytes)
//   [132] create date (12), create time (12)
//   [156] reserved (36)
// Then the Image information header (begins at offset 192):
//   [192] orientation (1)
//   [193] number of channels (1)
//   [194] reserved (2)
//   per-channel ImageChannel array of 8 channels * 32 bytes starting at 200:
//     designator byte0 (1), designator byte1 (1), bits per pixel (1),
//     reserved (1), pixels per line (4 BE), lines per image (4 BE), ...
//
// The CIN reader derives pixel buffer length from per-channel pixels-per-line
// / bits-per-pixel while iterating over image columns/rows — so we let the
// fuzzer pick those fields freely.

static inline void put_be32(unsigned char *p, uint32_t v) {
  p[0] = (unsigned char)((v >> 24) & 0xff);
  p[1] = (unsigned char)((v >> 16) & 0xff);
  p[2] = (unsigned char)((v >> 8) & 0xff);
  p[3] = (unsigned char)(v & 0xff);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Need enough bytes to carve the controlling header fields.
  if (size < 16) {
    return 0;
  }

  // Build a CIN container skeleton large enough for the file + image headers.
  // CIN image data offset / header sizes are read as big-endian 32-bit.
  const size_t kHeaderSize = 1024;   // generous room for file + image headers
  const size_t payload = size;       // fuzz bytes become the pixel payload
  const size_t total = kHeaderSize + payload;

  unsigned char *buf = (unsigned char *)calloc(1, total);
  if (buf == nullptr) {
    return 0;
  }

  // ---- File information header ----
  // magic 0x802A5FD7 (big-endian "SDPX"-like Cineon marker)
  buf[0] = 0x80;
  buf[1] = 0x2A;
  buf[2] = 0x5F;
  buf[3] = 0xD7;

  // image data offset (where pixels begin)
  put_be32(buf + 4, (uint32_t)kHeaderSize);
  // generic header length
  put_be32(buf + 8, 1024);
  // industry header length
  put_be32(buf + 12, 0);
  // user header length
  put_be32(buf + 16, 0);
  // total file size
  put_be32(buf + 20, (uint32_t)total);

  // version string
  memcpy(buf + 24, "V4.5\0\0\0\0", 8);

  // ---- Image information header (offset 192) ----
  size_t ih = 192;
  buf[ih + 0] = 0;    // orientation
  buf[ih + 1] = 1;    // number of channels (will be clamped by carved value)

  // Carve the controlling geometry fields from the fuzz bytes so the
  // fuzzer can drive dimension / bit-depth mismatches freely (no clamping).
  uint32_t fuzz_width  = (uint32_t)data[0] | ((uint32_t)data[1] << 8) |
                         ((uint32_t)data[2] << 16) | ((uint32_t)data[3] << 24);
  uint32_t fuzz_height = (uint32_t)data[4] | ((uint32_t)data[5] << 8) |
                         ((uint32_t)data[6] << 16) | ((uint32_t)data[7] << 24);
  uint8_t  fuzz_bpp    = data[8];
  uint8_t  fuzz_chan   = data[9];
  uint8_t  fuzz_desig0 = data[10];
  uint8_t  fuzz_desig1 = data[11];

  // number of channels controlled by fuzzer (1..8 range in reader)
  buf[ih + 1] = fuzz_chan;

  // Per-channel ImageChannel entries begin at offset 200, 32 bytes each.
  // Fill all 8 channel slots with the carved geometry so whichever count
  // the reader walks sees inconsistent width/height/bpp.
  for (int c = 0; c < 8; c++) {
    size_t co = 200 + (size_t)c * 32;
    buf[co + 0] = fuzz_desig0;                 // designator byte 0
    buf[co + 1] = fuzz_desig1;                 // designator byte 1
    buf[co + 2] = fuzz_bpp;                    // bits per pixel
    buf[co + 3] = 0;                           // reserved
    put_be32(buf + co + 4, fuzz_width);        // pixels per line
    put_be32(buf + co + 8, fuzz_height);       // lines per image
    // remaining channel metadata left zero
  }

  // Image orientation header geometry (some CIN variants store geometry here,
  // at offsets 456..): mirror the carved dimensions as big-endian floats/ints
  // are ignored by the reader; leave zeroed.

  // Copy the fuzz bytes as the raw pixel payload.
  memcpy(buf + kHeaderSize, data, payload);

  // Hand the synthesized CIN blob to the Magick++ public API.  SetImageInfo
  // detects the CIN magic and dispatches to ReadCINImage via ReadImage.
  try {
    const Magick::Blob blob(buf, total);
    Magick::Image image;
    image.read(blob);
    // Exercise a little further use of the decoded image to touch the
    // pixel cache paths the coder populated.
    (void)image.columns();
    (void)image.rows();
  } catch (Magick::Exception &) {
    // Library-level rejection: not a finding.
  } catch (std::exception &) {
  }

  free(buf);
  return 0;
}

#include "travis.cc"