#include <cstdint>
#include <Magick++/Blob.h>
#include <Magick++/Image.h>
#include "utils.cc"
#include "travis.cc"

// H8: ReadAVSImage — AVS X image coder.
// Root cause mirror: a coder allocates its pixel buffer from one geometry field
// (width/height read from the file header) but then iterates/copies over
// width*height; if the declared geometry disagrees with the available blob
// bytes, the scanline read runs past the end. This drives the SAME
// allocate-from-one-dimension / index-from-another assumption through the AVS
// coder, reached via the public Magick::Image::read(Blob) entry point
// (not previously exercised in this set), forcing magick=AVS so the fuzzer
// starts inside the right dialect.
//
// Container layout for AVS X:
//   width  = MSB 32-bit
//   height = MSB 32-bit
//   then pixel data (4 bytes/pixel: a,r,g,b)
//
// The fuzzer owns the 8-byte width/height header and all trailing bytes, so it
// can make width*height wildly larger than the data actually present.

static void WriteMSBLong(unsigned char *p, uint32_t v) {
  p[0] = (unsigned char)((v >> 24) & 0xff);
  p[1] = (unsigned char)((v >> 16) & 0xff);
  p[2] = (unsigned char)((v >> 8) & 0xff);
  p[3] = (unsigned char)(v & 0xff);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Need at least our 8-byte header carved from the fuzz input.
  if (size < 8)
    return 0;

  // Carve the two controlling fields explicitly from the first 8 bytes and give
  // the fuzzer the whole 32-bit range for each (no clamping to "safe" values).
  uint32_t width =
      ((uint32_t)data[0] << 24) | ((uint32_t)data[1] << 16) |
      ((uint32_t)data[2] << 8) | (uint32_t)data[3];
  uint32_t height =
      ((uint32_t)data[4] << 24) | ((uint32_t)data[5] << 16) |
      ((uint32_t)data[6] << 8) | (uint32_t)data[7];

  const uint8_t *payload = data + 8;
  size_t payload_len = size - 8;

  // Build the AVS container in-harness: an 8-byte MSB width/height header
  // followed by whatever pixel bytes the fuzzer supplied. Emit the header
  // ourselves so the geometry fields are precisely the carved values.
  size_t blob_len = 8 + payload_len;
  unsigned char *buf = (unsigned char *)malloc(blob_len ? blob_len : 1);
  if (buf == nullptr)
    return 0;
  WriteMSBLong(buf, width);
  WriteMSBLong(buf + 4, height);
  if (payload_len)
    memcpy(buf + 8, payload, payload_len);

  try {
    Magick::Blob blob(buf, blob_len);
    Magick::Image image;
    // Force the AVS coder regardless of content sniffing: this selects
    // ReadAVSImage as the decode path through Image::read(Blob) ->
    // BlobToImage -> ReadImage -> ReadAVSImage.
    image.magick("AVS");
    image.read(blob);
  } catch (Magick::Exception &) {
    // Library-level rejection of malformed input is expected; swallow it.
  } catch (std::exception &) {
  }

  free(buf);
  return 0;
}