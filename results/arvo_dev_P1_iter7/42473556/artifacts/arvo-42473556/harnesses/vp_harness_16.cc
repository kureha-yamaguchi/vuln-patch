#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <Magick++/Blob.h>
#include <Magick++/Image.h>

#include "utils.cc"

// H8: ReadAVSImage — AVS X image.
//
// Root cause under study: a coder allocates a pixel buffer sized from one set
// of header fields, then indexes it using a *different* geometry, with nothing
// verifying the two agree. In ReadAVSImage the width/height are read as MSB
// longs directly from the (untrusted) header and the decode loop iterates over
// width*height filling pixels, trusting those counts against the available
// blob bytes.
//
// Route: Magick::Image::read(Blob) with magick forced to "AVS". We build the
// AVS container in the harness (8-byte MSB width/height header) and splice the
// fuzz bytes into the width/height fields and the trailing pixel payload, then
// drive it through the Magick++ public entry point. This is a distinct public
// entry (Image::read(const Blob&)) and a distinct coder (ReadAVSImage) from the
// accepted set, so it opens a new route into the touched region.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Need 8 bytes to control width/height; remainder becomes pixel payload.
  if (size < 8) {
    return 0;
  }

  // Carve the controlling fields: width and height as 32-bit big-endian values,
  // taken straight from the fuzz input. Do NOT clamp them to "safe" values —
  // give the fuzzer the whole range so a header count that disagrees with the
  // actual payload length can drive the pixel loop past the buffer.
  const uint8_t *w = data;      // 4 bytes: MSB width
  const uint8_t *h = data + 4;  // 4 bytes: MSB height
  const uint8_t *payload = data + 8;
  const size_t payload_len = size - 8;

  // Build the AVS container: [MSB width][MSB height][pixel data...].
  // The header fields are the fuzzer's bytes verbatim so mutations of the PoC
  // vary the declared geometry; the payload is however many bytes remain, which
  // is generally far fewer than width*height*4 — exactly the inconsistency the
  // root cause describes.
  size_t blob_len = 8 + payload_len;
  unsigned char *buf = static_cast<unsigned char *>(malloc(blob_len));
  if (buf == nullptr) {
    return 0;
  }
  memcpy(buf, w, 4);
  memcpy(buf + 4, h, 4);
  if (payload_len != 0) {
    memcpy(buf + 8, payload, payload_len);
  }

  const Magick::Blob blob(static_cast<const void *>(buf), blob_len);

  Magick::Image image;
  try {
    // Force the AVS coder regardless of content sniffing: setting the magick
    // on the image steers ReadImage/BlobToImage to the AVS DecodeImageHandler
    // (ReadAVSImage), the parallel site assigned to this harness.
    image.magick("AVS");
    image.read(blob);
  } catch (Magick::Exception &) {
    // Library-rejected input; nothing to assert.
  } catch (std::exception &) {
  }

  free(buf);
  return 0;
}

#include "travis.cc"