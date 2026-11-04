#include <cstdint>
#include <Magick++/Blob.h>
#include <Magick++/Image.h>
#include "utils.cc"

// H6: ReadCINImage. Route into the region via the CIN coder by forcing the
// Kodak Cineon container magick and letting the fuzzer own the image-dimension
// and channel-descriptor fields of the CINInfo header, which ReadCINImage uses
// to size and index its scanline buffer (same allocate-from-one-field /
// index-from-another geometry-trust pattern as the jp2 crash).
//
// We additionally take the NEW public route Magick::Image::read(const Blob&)
// combined with image.magick("CIN") so SetImageInfo selects the CIN coder
// regardless of the fuzzed header bytes -- a different entry path than the
// accepted BlobToImage/ReadBMPImage harnesses.

// The Cineon file header uses a big-endian magic number 0x802A5FD7 at offset 0.
// After the file info header comes the image information header which carries
// per-element descriptors (bit depth, designator) and the pixel-layout fields.
// We emit a minimal fixed skeleton and splice the fuzz bytes into the
// width/height/channel area so the decoder loop is driven by attacker geometry.

static void put_be32(unsigned char *p, uint32_t v) {
  p[0] = (unsigned char)(v >> 24);
  p[1] = (unsigned char)(v >> 16);
  p[2] = (unsigned char)(v >> 8);
  p[3] = (unsigned char)(v);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size < 16)
    return 0;

  // Build a CIN container. The file information header is 1024 bytes in a
  // real Cineon file; we construct a header region and then splice the fuzz
  // payload into it so the fuzzer owns the dimension / descriptor fields that
  // ReadCINImage trusts.
  //
  // Layout we care about (offsets per Cineon spec, big-endian):
  //   0x000  magic                (fixed 0x802A5FD7)
  //   0x004  image data offset
  //   0x018  image info header offset region
  //   0x300  image information header begins:
  //          +0   orientation (1 byte)
  //          +1   number of channels (1 byte)
  //          +2   padding (2 bytes)
  //          per-channel descriptor blocks follow, each 32 bytes:
  //              +0 designator byte 0
  //              +1 designator byte 1
  //              +2 bits per pixel
  //              +3 pad
  //              +4 pixels per line (32-bit)
  //              +8 lines per image (32-bit)
  //
  // We place fuzzed bytes into the channel count, bit depth, and the
  // pixels-per-line / lines-per-image fields.

  const size_t kHeader = 1024;
  size_t total = kHeader + size; // append remaining fuzz bytes as pixel data
  unsigned char *buf = (unsigned char *)calloc(1, total);
  if (buf == nullptr)
    return 0;

  // Magic number (big-endian Cineon).
  put_be32(buf + 0x000, 0x802A5FD7u);

  // Image data offset -> right after our header.
  put_be32(buf + 0x004, (uint32_t)kHeader);

  // Generic section header length / industry header offsets left zero; the
  // reader tolerates zeros for the fields we don't drive.

  // Image information header region.
  const size_t infoOff = 0x300;

  // orientation
  buf[infoOff + 0] = 0;

  // number of channels -- carved from fuzz input (unclamped; gives the whole
  // range so inconsistent channel counts can be explored).
  uint8_t channels = data[0];
  buf[infoOff + 1] = channels;

  buf[infoOff + 2] = 0;
  buf[infoOff + 3] = 0;

  // First channel descriptor block.
  size_t chanOff = infoOff + 4;
  buf[chanOff + 0] = data[1];        // metric / designator 0
  buf[chanOff + 1] = data[2];        // designator 1
  buf[chanOff + 2] = data[3];        // bits per pixel (unclamped)
  buf[chanOff + 3] = 0;              // pad

  // pixels-per-line and lines-per-image: the geometry the scanline loop trusts.
  uint32_t ppl = ((uint32_t)data[4] << 24) | ((uint32_t)data[5] << 16) |
                 ((uint32_t)data[6] << 8) | (uint32_t)data[7];
  uint32_t lpi = ((uint32_t)data[8] << 24) | ((uint32_t)data[9] << 16) |
                 ((uint32_t)data[10] << 8) | (uint32_t)data[11];
  put_be32(buf + chanOff + 4, ppl);
  put_be32(buf + chanOff + 8, lpi);

  // Also mirror the dimensions into the second descriptor block so multi-
  // channel parses see a (possibly inconsistent) geometry too.
  size_t chan2 = chanOff + 32;
  if (chan2 + 12 <= infoOff + 0x100) {
    buf[chan2 + 0] = data[12];
    buf[chan2 + 2] = data[13];
    put_be32(buf + chan2 + 4, ppl);
    put_be32(buf + chan2 + 8, lpi);
  }

  // Append the remaining fuzz bytes as the pixel payload, so there is some
  // bitstream for the scanline reads to run against.
  memcpy(buf + kHeader, data, size);

  Magick::Blob blob(buf, total);
  Magick::Image image;
  try {
    // Force the CIN coder selection via a new public entry path:
    // set the format on the Image, then read the blob.
    image.magick("CIN");
    image.read(blob);
  } catch (Magick::Exception &) {
    // ignore library-rejected inputs
  } catch (std::exception &) {
  }

  free(buf);
  return 0;
}

#include "travis.cc"