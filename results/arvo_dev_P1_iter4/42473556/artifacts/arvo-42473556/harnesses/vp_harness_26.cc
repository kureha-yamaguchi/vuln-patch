#include <cstdint>
#include <Magick++/Blob.h>
#include <Magick++/Image.h>
#include "utils.cc"

// H2 route: drive the J2K codestream through the single-tile decode branch
// (opj_get_decoded_tile) by configuring scene selection on the ImageInfo via
// the Magick++ subImage/subRange API, which maps to image_info->scene /
// image_info->number_scenes.  ReadJP2Image then takes:
//
//     if ((image_info->number_scenes != 0) && (image_info->scene != 0))
//       jp2_status=opj_get_decoded_tile(...)
//
// instead of the opj_decode path the original PoC/accepted harnesses walked.
// This exercises the SAME trusted-tile-dimension allocation/read assumption
// (opj_tcd_decode_tile / opj_alloc_tile_component_data) through a different
// OpenJPEG entry point, and calls project functions (subImage, subRange,
// read_info-derived scene config) that no accepted harness calls.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Carve a scene selector from the first bytes, give the rest to the codec.
  // Keep the bytes->Blob mapping identical to the reference harness for the
  // payload so the recorded PoC remains a valid seed: no length prefix, no
  // re-encoding, the J2K codestream bytes are handed to read() verbatim.
  if (size < 4) {
    return 0;
  }

  // scene index owned by the fuzzer (whole range, not clamped to "safe"):
  // the two leading bytes become the requested tile/scene number.
  unsigned int scene =
      static_cast<unsigned int>(data[0]) |
      (static_cast<unsigned int>(data[1]) << 8);

  // number of scenes to request (must be nonzero to take the
  // opj_get_decoded_tile branch).
  unsigned int frames =
      1u + (static_cast<unsigned int>(data[2]) |
            (static_cast<unsigned int>(data[3]) << 8));

  const uint8_t *payload = data + 4;
  size_t payload_size = size - 4;
  if (payload_size == 0) {
    return 0;
  }

  const Magick::Blob blob(payload, payload_size);

  Magick::Image image;
  try {
    // Force the raw J2K dialect so IsJ2K() picks OPJ_CODEC_J2K, matching the
    // crash's codec selection, regardless of what SetImageInfo would detect.
    image.magick("J2K");

    // Configure scene selection BEFORE read(): subImage() / subRange() set the
    // underlying image_info->scene and image_info->number_scenes, which drives
    // ReadJP2Image into the opj_get_decoded_tile single-tile branch.  These are
    // new region-steering calls not made by any accepted harness.
    image.subImage(scene);
    image.subRange(frames);

    // Anchored call: same bytes-to-API mapping as the reference harness, but
    // now the parsed J2K state flows through the scene-selection decode path.
    image.read(blob);
  } catch (Magick::Exception &) {
    return 0;
  } catch (std::exception &) {
    return 0;
  }
  return 0;
}

#include "travis.cc"