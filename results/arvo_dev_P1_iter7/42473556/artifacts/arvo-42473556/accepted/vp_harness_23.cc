#include <cstdint>

#include <Magick++/Blob.h>
#include <Magick++/Image.h>

#include "utils.cc"

// H9: ReadAAIImage — AAI Dune coder.
//
// Route: Magick::Image::read(Blob) with magick forced to "AAI".
// This drives BlobToImage -> ReadImage -> ReadAAIImage, a public entry
// point and coder path no accepted harness in this set has walked
// (they drive JP2 / BMP / BGR). The AAI coder reads LSB width/height
// longs from the header and then iterates width*height filling pixels;
// it trusts those counts against the available blob bytes. We carve the
// width/height longs explicitly from the first fuzz bytes and hand the
// rest as the pixel body, giving libFuzzer the full range of those
// fields so it can violate the trusted-geometry assumption.
//
// We build the AAI container in-harness: 4-byte LSB width, 4-byte LSB
// height, then the pixel payload. The fuzzer owns all of it.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Need at least the two LSB longs we splice into the header fields.
  if (size < 8) {
    return 0;
  }

  // Carve the controlling width/height from the fuzz bytes (full range,
  // unclamped). These become the AAI header dimensions that the coder
  // trusts when iterating the pixel loop.
  const uint8_t *w = data;           // 4 bytes -> LSB width long
  const uint8_t *h = data + 4;       // 4 bytes -> LSB height long
  const uint8_t *body = data + 8;    // remainder -> pixel payload
  const size_t body_len = size - 8;

  // Assemble the raw AAI codestream: LSB width, LSB height, then body.
  // Keeping the header layout exact is what puts the fuzzer "inside the
  // right dialect" so ReadAAIImage's ReadBlobLSBLong() picks up our
  // carved values directly.
  const size_t total = 8 + body_len;
  uint8_t *buf = static_cast<uint8_t *>(malloc(total));
  if (buf == nullptr) {
    return 0;
  }
  // width (LSB)
  buf[0] = w[0];
  buf[1] = w[1];
  buf[2] = w[2];
  buf[3] = w[3];
  // height (LSB)
  buf[4] = h[0];
  buf[5] = h[1];
  buf[6] = h[2];
  buf[7] = h[3];
  if (body_len != 0) {
    memcpy(buf + 8, body, body_len);
  }

  const Magick::Blob blob(static_cast<const void *>(buf), total);

  Magick::Image image;
  try {
    // Force the AAI coder regardless of content sniffing.
    image.magick("AAI");
    image.fileName("AAI:");
    image.read(blob);
  } catch (Magick::Exception &) {
    // Library rejected the input cleanly; not a finding.
  } catch (std::exception &) {
  }

  free(buf);
  return 0;
}

#include "travis.cc"