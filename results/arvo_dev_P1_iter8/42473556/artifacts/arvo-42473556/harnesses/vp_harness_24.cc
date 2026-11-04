#include <cstdint>
#include <Magick++/Blob.h>
#include <Magick++/Image.h>
#include "utils.cc"

// H2: ReadJP2Image via the extract/size path.
// Magick::Image::read(const Blob &, const Geometry &) sets image->columns/rows
// and image->extract_info BEFORE the decode, so ReadJP2Image takes the
// (image->columns != 0 && image->rows != 0) branch and calls
// opj_set_decode_area(jp2_codec,jp2_image, x, y, x+columns, y+rows).
// This drives the same J2K SIZ/tile-geometry bytes through the crop/extract
// decode area path rather than the plain full-image opj_decode path used by
// the original PoC harness.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Carve extract-region controlling fields from the fuzz bytes explicitly,
  // then hand the full range to the library (no clamping to "safe" values).
  if (size < 8) {
    return 0;
  }

  // width / height of the requested extract region
  uint16_t w = static_cast<uint16_t>(data[0] | (data[1] << 8));
  uint16_t h = static_cast<uint16_t>(data[2] | (data[3] << 8));
  // x / y offset of the requested extract region
  uint16_t xoff = static_cast<uint16_t>(data[4] | (data[5] << 8));
  uint16_t yoff = static_cast<uint16_t>(data[6] | (data[7] << 8));

  // Remaining bytes are the raw image payload (the PoC's J2K codestream:
  // ff 4f ff 51 ...). Keep the bytes-to-API mapping intact so the recorded
  // PoC remains a valid seed; only the leading 8 header bytes are consumed
  // for the region geometry.
  const uint8_t *payload = data + 8;
  size_t payload_len = size - 8;

  const Magick::Blob blob(payload, payload_len);

  // Geometry with non-zero width/height and an offset so extract_info.x/y and
  // image->columns/rows are set, forcing the opj_set_decode_area branch.
  Magick::Geometry region(
      static_cast<size_t>(w == 0 ? 1 : w),
      static_cast<size_t>(h == 0 ? 1 : h),
      static_cast<ssize_t>(xoff),
      static_cast<ssize_t>(yoff));

  Magick::Image image;
  try {
    // Hint the J2K dialect so the reader takes the OPJ_CODEC_J2K branch
    // regardless of magic detection on a mutated blob.
    image.magick("J2K");
    // read(Blob, Geometry) -> sets size/extract before decode -> extract path.
    image.read(blob, region);
  } catch (Magick::Exception &) {
    return 0;
  } catch (...) {
    return 0;
  }

  return 0;
}

#include "travis.cc"