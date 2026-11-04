#include <cstdint>
#include <Magick++/Blob.h>
#include <Magick++/Image.h>
#include "utils.cc"
#include "travis.cc"

// H3: ReadJP2Image via extract/decode-area branch (opj_set_decode_area).
//
// Route: drive the SAME J2K codestream bytes through Magick++ Image::read,
// but first establish a crop/extract geometry on the image so that, during
// the JP2 decode path, image->columns/rows are non-zero and ReadJP2Image
// calls opj_set_decode_area() with extract_info-derived coordinates before
// opj_decode(). The reference harness only read+cropped AFTER decode; here we
// set the extract geometry on the ImageInfo (via the Image's attributes) so
// that the decode-area branch runs inside ReadJP2Image itself.
//
// The controlling fields (crop width/height and X/Y offset) are carved from
// the fuzz bytes and handed to libFuzzer's full range (no clamping to "safe"
// values), so mismatched extract bounds vs. the header-declared tile buffer
// can index out of the allocated component data.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Need the geometry controls plus a codestream payload.
  if (size < 8) {
    return 0;
  }

  // Carve the controlling fields explicitly from the fuzz bytes.
  uint16_t width  = static_cast<uint16_t>(data[0] | (data[1] << 8));
  uint16_t height = static_cast<uint16_t>(data[2] | (data[3] << 8));
  int16_t  xoff   = static_cast<int16_t>(data[4] | (data[5] << 8));
  int16_t  yoff   = static_cast<int16_t>(data[6] | (data[7] << 8));

  // Remaining bytes are the J2K/JP2 codestream payload, passed verbatim so the
  // recorded PoC (which is the whole blob minus our 8-byte geometry header)
  // reaches ReadJP2Image unaltered.
  const Magick::Blob blob(data + 8, size - 8);

  Magick::Image image;

  // Give the image a crop/extract geometry. When the JP2 coder is re-entered
  // through read(), image->columns/rows will be non-zero, so ReadJP2Image
  // takes the opj_set_decode_area() branch with these extract coordinates.
  try {
    Magick::Geometry geom(width, height,
                          static_cast<ssize_t>(xoff),
                          static_cast<ssize_t>(yoff));
    // Mark it as a usable (non-empty) geometry so it drives extract bounds.
    geom.isValid(true);
    image.crop(geom);
  } catch (Magick::Exception &) {
    // Geometry construction may reject some fuzzed values; ignore and continue.
  } catch (...) {
  }

  try {
    // Primary anchored call: drive the SAME codestream into the JP2 decode
    // path. With the crop geometry established above, the decode-area branch
    // inside ReadJP2Image is exercised.
    image.read(blob);

    // Explore further: re-apply an extract from the fuzzed geometry on the
    // decoded image, then read again to drive the decode path a second time
    // through the same mismatched-geometry state.
    try {
      Magick::Geometry geom2(width, height,
                             static_cast<ssize_t>(xoff),
                             static_cast<ssize_t>(yoff));
      geom2.isValid(true);
      image.crop(geom2);
    } catch (...) {
    }

    image.read(blob);
  } catch (Magick::Exception &) {
    return 0;
  } catch (...) {
    return 0;
  }

  return 0;
}