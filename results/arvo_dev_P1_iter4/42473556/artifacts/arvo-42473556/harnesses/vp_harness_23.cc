#include <cstdint>
#include <Magick++/Blob.h>
#include <Magick++/Image.h>
#include "utils.cc"

// H2 route: drive the J2K codestream into ReadJP2Image's
// opj_get_decoded_tile() branch by configuring scene selection on the
// Magick::Image object BEFORE Magick::Image::read(const Blob&).
//
// ReadJP2Image takes:
//     if ((image_info->number_scenes != 0) && (image_info->scene != 0))
//        jp2_status=opj_get_decoded_tile(...)
// which reaches opj_tcd_decode_tile / opj_alloc_tile_component_data via a
// path DIFFERENT from opj_decode -- a route no accepted harness walks.
//
// The reference harness used MagickWand's MagickReadImageBlob; this harness
// uses the Magick++ C++ public entry Magick::Image::read(const Blob&) with
// subImage()/subRange() set, which sets image_info->scene/number_scenes.
// None of the scene-selection accessors are in the "already called" list.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Need at least 2 bytes to carve a scene selector, plus a codestream body.
  if (size < 3) {
    return 0;
  }

  // Carve the single-tile scene index from the first byte. Hand the fuzzer
  // the whole range (no clamping) so it can request arbitrary tile indices
  // into opj_get_decoded_tile -- this is exactly the controlling value that
  // selects which tile component buffer is allocated and then read.
  const unsigned int scene = static_cast<unsigned int>(data[0]) + 1u;
  const unsigned int count = static_cast<unsigned int>(data[1]) + 1u;

  // The remaining bytes are the raw J2K codestream payload, spliced in
  // verbatim (same bytes-to-API mapping as the reference harness: no length
  // prefix, no re-encoding). The PoC (ff 4f ff 51 ...) remains a valid seed
  // for this payload region.
  const uint8_t *payload = data + 2;
  const size_t payload_len = size - 2;

  const Magick::Blob blob(payload, payload_len);

  Magick::Image image;
  try {
    // Force the JP2/J2K coder regardless of autodetection so the raw
    // codestream reaches ReadJP2Image.
    image.magick("J2K");

    // Configure single-tile / scene-selection decode. These set
    // image_info->scene and image_info->number_scenes, which drives
    // ReadJP2Image down the opj_get_decoded_tile() branch instead of
    // opj_decode(). subImage/subRange are public Magick++ entry points not
    // exercised by any accepted harness.
    image.subImage(scene);
    image.subRange(count);

    image.read(blob);
  } catch (Magick::Exception &) {
    return 0;
  } catch (std::exception &) {
    return 0;
  }
  return 0;
}

#include "travis.cc"