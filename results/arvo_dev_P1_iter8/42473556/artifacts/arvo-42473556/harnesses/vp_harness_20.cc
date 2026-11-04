#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <Magick++/Blob.h>
#include <Magick++/Image.h>
#include <Magick++/Geometry.h>

#include "utils.cc"

// H2: drive ReadJP2Image through the opj_set_decode_area / crop-extract branch.
//
// In ReadJP2Image the code takes the extract path when
//   (image->columns != 0) && (image->rows != 0)
// which is set up before the decode by the ImageInfo size/extract geometry.
// Magick++'s read(const Geometry &, const Blob &) sets imageInfo()->size
// (and the extract region) before calling BlobToImage -> ReadImage ->
// ReadJP2Image, so opj_set_decode_area() is invoked with a caller-supplied
// width/height BEFORE opj_decode(). No accepted harness drives this overload,
// so this is a new route into the region.
//
// We carve the extract geometry (x, y, width, height) from the first bytes so
// libFuzzer owns the full range of those controlling fields, then splice the
// remaining fuzz bytes (the J2K codestream, seeded by the PoC) into the Blob.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // 4 x uint16 header for the extract geometry, then the codestream payload.
  const size_t kHdr = sizeof(uint16_t) * 4;
  if (size < kHdr + 4) {
    return 0;
  }

  uint16_t w, h, xoff, yoff;
  std::memcpy(&w, data + 0, sizeof(w));
  std::memcpy(&h, data + 2, sizeof(h));
  std::memcpy(&xoff, data + 4, sizeof(xoff));
  std::memcpy(&yoff, data + 6, sizeof(yoff));

  const uint8_t *payload = data + kHdr;
  const size_t payload_size = size - kHdr;

  const Magick::Blob blob(payload, payload_size);

  try {
    Magick::Image image;

    // Build a geometry whose width/height become imageInfo()->size, forcing
    // image->columns/rows != 0 inside ReadJP2Image so the opj_set_decode_area
    // extract branch runs. Keep the full fuzz-controlled range (no clamp) so
    // the decode-area dimensions can violate the tile/component assumption.
    Magick::Geometry geom(static_cast<size_t>(w), static_cast<size_t>(h),
                          static_cast<ssize_t>(xoff),
                          static_cast<ssize_t>(yoff));

    // read(Geometry, Blob) sets the size/extract info on the ImageInfo before
    // decoding -> this is the crop/extract decode route (H2), distinct from the
    // plain read(Blob) path the other harnesses walk.
    image.read(geom, blob);

    // If the extract decode happened to succeed, exercise the post-decode
    // geometry helpers (also a sibling trust-the-geometry site).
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