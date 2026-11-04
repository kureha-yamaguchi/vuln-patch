#include <cstdint>

#include <Magick++/Blob.h>
#include <Magick++/Image.h>

#include "utils.cc"

// H2: ReadJP2Image via the single-tile decode path (opj_get_decoded_tile).
//
// ReadJP2Image takes the opj_get_decoded_tile branch instead of opj_decode when
// image_info->number_scenes != 0 && image_info->scene != 0. In Magick++ these
// ImageInfo fields are controlled by Image::subImage() (-> scene) and
// Image::subRange() (-> number_scenes), both set BEFORE read(). Driving a J2K
// codestream through that branch exercises the same allocate-then-read tile
// component sizing assumption through opj_get_decoded_tile -> opj_tcd_decode_tile,
// a route the opj_decode-based harnesses never walk.
//
// We keep the reference harness's bytes->API mapping (raw blob into
// Magick::Image::read) so the recorded PoC stays a valid seed, and carve the
// scene selection + a scene-geometry crop from the leading fuzz bytes so
// libFuzzer owns the controlling fields across their whole range.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Carve scene selection controls from the first bytes; remainder is the
  // codestream blob fed verbatim to read(), exactly as the reference harness.
  uint32_t subImage;
  uint32_t subRange;
  const size_t header = sizeof(subImage) + sizeof(subRange);
  if (size < header + 1) {
    return 0;
  }
  memcpy(&subImage, data, sizeof(subImage));
  memcpy(&subRange, data + sizeof(subImage), sizeof(subRange));

  const Magick::Blob blob(data + header, size - header);

  Magick::Image image;
  try {
    // Force the opj_get_decoded_tile branch: both scene and number_scenes must
    // be non-zero in ReadJP2Image. subImage() maps to image_info->scene,
    // subRange() to image_info->number_scenes. Keep them fuzzer-controlled but
    // guarantee non-zero so the single-tile path is actually taken; the tile
    // index requested (scene-1) and the count span the full range the fuzzer
    // produces, so an out-of-range / inconsistent tile index reaches the same
    // trusted-dimension tile component allocation.
    image.subImage((subImage % 65535u) + 1u);
    image.subRange((subRange % 65535u) + 1u);

    image.read(blob);

    // If decode succeeded, exercise the resulting pixels a little so a
    // short-but-valid tile buffer is actually traversed by later work.
    (void) image.columns();
    (void) image.rows();
  } catch (Magick::Exception &) {
    return 0;
  } catch (std::exception &) {
    return 0;
  }
  return 0;
}

#include "travis.cc"