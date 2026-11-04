#include <cstdint>

#include <Magick++/Blob.h>
#include <Magick++/Image.h>
#include <Magick++/Geometry.h>

#include "utils.cc"

// H2: drive ReadJP2Image through the crop/extract region path.
//
// In ReadJP2Image, when image->columns != 0 && image->rows != 0 the reader
// invokes opj_set_decode_area(...) using image->extract_info + columns/rows
// BEFORE opj_decode(). We reach that branch from Magick++ by giving the
// Image a size hint (Image::size) before read(Blob), so AcquireImage picks
// up non-zero columns/rows. The fuzzer owns the J2K SIZ/tile markers in the
// remaining bytes; we carve the extract geometry from the leading bytes and
// hand the full range to libFuzzer (no clamping).

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Need: width(2) height(2) xoff(2) yoff(2) + at least some payload.
  const size_t kHeader = 8;
  if (size < kHeader + 4) {
    return 0;
  }

  uint16_t width  = *reinterpret_cast<const uint16_t *>(data + 0);
  uint16_t height = *reinterpret_cast<const uint16_t *>(data + 2);
  uint16_t xoff   = *reinterpret_cast<const uint16_t *>(data + 4);
  uint16_t yoff   = *reinterpret_cast<const uint16_t *>(data + 6);

  const uint8_t *payload = data + kHeader;
  size_t payload_len = size - kHeader;

  const Magick::Blob blob(payload, payload_len);

  Magick::Image image;
  try {
    // Force the extract/crop region branch: populate columns/rows and the
    // extract offset so ReadJP2Image calls opj_set_decode_area before decode.
    Magick::Geometry region(static_cast<size_t>(width),
                            static_cast<size_t>(height),
                            static_cast<ssize_t>(xoff),
                            static_cast<ssize_t>(yoff));
    // size() seeds image->columns/rows (the read size hint) so the extract
    // branch in ReadJP2Image is taken.
    image.size(region);

    // Also request JP2/J2K so SetImageInfo's detection lands on the JP2 coder
    // even if the magick bytes vary under mutation.
    image.magick("J2K");

    image.read(blob);

    // Exercise the decoded geometry a little so a fixed build still does work.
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