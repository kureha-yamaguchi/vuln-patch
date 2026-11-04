#include <cstdint>
#include <Magick++/Blob.h>
#include <Magick++/Image.h>
#include "utils.cc"

// H8: ReadAVSImage via Magick::Image::read(Blob) with an AVS-detected blob.
//
// New route into the region: this harness uses the C++ Magick::Image::read(Blob)
// public entry point (not yet exercised by the set) and forces the AVS coder
// (magick='AVS') rather than JP2/BMP/BGR. The AVS X coder reads width/height as
// MSB longs from the header, then iterates width*height copying 4-byte RGBA
// quanta from a buffer it sizes from the same (untrusted) width/height. The
// root-cause pattern is identical to the JP2 crash: a pixel buffer whose size
// derives from one set of header dimensions, indexed by a loop driven from those
// same declared dimensions, with no cross-check against the actual blob length.
//
// We carve the controlling fields (width, height) explicitly from the fuzz bytes
// and emit them as the AVS 8-byte MSB header, then splice the remaining fuzz
// bytes in as the pixel payload. libFuzzer owns the whole range of width/height,
// so it can drive declared geometry that disagrees with the available payload.

static void InitOnce() {
  static bool initialized = false;
  if (!initialized) {
    initialized = true;
  }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  InitOnce();

  // Need at least the 4 bytes we consume to form width/height (2 bytes each,
  // promoted into MSB longs). Keep the minimum small so the PoC-mutation space
  // stays dense.
  if (size < 4)
    return 0;

  // Carve the two controlling header fields from the fuzz bytes. We take 16-bit
  // values and place them into the low half of the AVS 32-bit MSB width/height,
  // giving the fuzzer full control over the declared geometry while keeping the
  // numbers in a range that still allocates (rather than instantly OOMing).
  const uint32_t width  = (uint32_t)((data[0] << 8) | data[1]);
  const uint32_t height = (uint32_t)((data[2] << 8) | data[3]);

  const uint8_t *payload = data + 4;
  const size_t payload_len = size - 4;

  // Build the AVS container in-harness: 8-byte MSB header (width, height) then
  // the raw payload as pixel data. AVS pixel data is 4 bytes per pixel, so a
  // declared width*height larger than payload_len/4 drives the overrun.
  size_t blob_len = 8 + payload_len;
  unsigned char *buf = (unsigned char *)malloc(blob_len);
  if (buf == nullptr)
    return 0;

  // MSB (big-endian) width.
  buf[0] = (unsigned char)((width >> 24) & 0xff);
  buf[1] = (unsigned char)((width >> 16) & 0xff);
  buf[2] = (unsigned char)((width >> 8) & 0xff);
  buf[3] = (unsigned char)(width & 0xff);
  // MSB (big-endian) height.
  buf[4] = (unsigned char)((height >> 24) & 0xff);
  buf[5] = (unsigned char)((height >> 16) & 0xff);
  buf[6] = (unsigned char)((height >> 8) & 0xff);
  buf[7] = (unsigned char)(height & 0xff);

  if (payload_len != 0)
    memcpy(buf + 8, payload, payload_len);

  // Drive the AVS blob through the C++ public entry point with the format forced.
  try {
    Magick::Blob blob(buf, blob_len);
    Magick::Image image;
    image.magick("AVS");      // force the AVS coder branch
    image.fileName("AVS:");   // ensure the magick prefix sticks through SetImageInfo
    image.read(blob);
  } catch (Magick::Exception &) {
    // Library-rejected input; not a finding.
  } catch (std::exception &) {
  }

  free(buf);
  return 0;
}

#include "travis.cc"