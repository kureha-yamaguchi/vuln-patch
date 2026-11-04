#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <Magick++/Blob.h>
#include <Magick++/Image.h>
#include <Magick++/Geometry.h>

#include "utils.cc"

// H11: ReadBGRImage — raw BGR interleaved reader trusts image_info->size
// (columns*rows) geometry against the short supplied blob and overreads the
// pixel buffer. Route: Magick++ Image::read(Blob) -> BlobToImage -> ReadImage
// -> ReadBGRImage, with magick="BGR:" and a fuzzer-controlled size string.
//
// This opens a new route into the region: it drives the input through the
// Magick++ Image::size()/magick()/read(Blob) public entry (not exercised by
// the accepted MagickWand/BlobToImage harnesses), with the controlling
// geometry fields carved from the fuzz bytes and given the full range.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Need at least the two geometry words (width,height) plus a payload byte.
  if (size < 4 + 1)
    return 0;

  // Carve the controlling fields directly from the fuzz bytes. These are the
  // declared columns/rows the BGR reader will iterate over. Give libFuzzer the
  // whole 16-bit range for each; do NOT clamp them to "safe" values — the bug
  // is a mismatch between declared geometry and the available payload.
  uint16_t width  = (uint16_t)(data[0] | (data[1] << 8));
  uint16_t height = (uint16_t)(data[2] | (data[3] << 8));

  // The remainder is the raw BGR payload. It is deliberately short relative to
  // width*height*bytes_per_pixel, so the reader can overread if unguarded.
  const uint8_t *payload = data + 4;
  size_t payload_len = size - 4;

  // Build the size hint string "WxH" from the carved fields.
  char sizestr[64];
  std::snprintf(sizestr, sizeof(sizestr), "%ux%u",
                (unsigned)width, (unsigned)height);

  try {
    Magick::Blob blob(payload, payload_len);
    Magick::Image image;

    // Set the raw-image geometry hint (populates image_info->size) and force
    // the BGR coder so ReadBGRImage is reached regardless of payload content.
    image.size(Magick::Geometry(sizestr));
    image.magick("BGR");

    // Drive the input through the Magick++ Image::read(Blob) public entry.
    image.read(blob);

    // If decoding somehow succeeded, touch the geometry so the pixel path is
    // actually exercised rather than lazily skipped.
    (void) image.columns();
    (void) image.rows();
  } catch (Magick::Exception &) {
    return 0;
  } catch (...) {
    return 0;
  }
  return 0;
}

#include "travis.cc"