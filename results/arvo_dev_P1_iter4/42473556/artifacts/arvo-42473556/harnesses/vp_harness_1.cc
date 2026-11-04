#include <cstdint>
#include <Magick++/Blob.h>
#include <Magick++/Image.h>
#include "utils.cc"

// H2: Drive ReadJP2Image through the opj_get_decoded_tile branch by setting
// image_info->number_scenes and image_info->scene (via Magick++ subImage /
// subRange, i.e. the "scene selection" dialect). The anchor PoC is a raw J2K
// codestream (first bytes ff 4f ff 51 ...), so we keep the reference harness's
// bytes-to-Blob mapping and only diverge by requesting a single tile/scene.
//
// Root cause under test: ReadJP2Image trusts codestream SIZ/COD tile-component
// dimensions when allocating vs reading tile component data. The scene branch
// reaches opj_get_decoded_tile -> opj_tcd_decode_tile -> the same under-sized
// allocation, so a dimension-mismatched codestream over-reads there too.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Need a few control bytes plus some payload.
  if (size < 4) {
    return 0;
  }

  // Carve the scene/number_scenes request from the first bytes. Give the fuzzer
  // the whole 16-bit range for the requested tile index (scene-1 is passed to
  // opj_get_decoded_tile); do NOT clamp to a "safe" value.
  uint16_t scene_sel = static_cast<uint16_t>(data[0] | (data[1] << 8));
  // A small number_scenes count; keep it >=1 so the scene branch is taken.
  uint16_t scene_count = static_cast<uint16_t>(data[2] | (data[3] << 8));
  if (scene_count == 0) {
    scene_count = 1;
  }

  // Remaining bytes are the codestream payload, passed verbatim as a Blob
  // (same construction as the reference harness: no length prefix, no
  // re-encoding). The seed PoC begins with the J2K SOC/SIZ markers and will
  // select OPJ_CODEC_J2K inside ReadJP2Image.
  const uint8_t *payload = data + 4;
  size_t payload_size = size - 4;
  if (payload_size == 0) {
    return 0;
  }

  const Magick::Blob blob(payload, payload_size);

  Magick::Image image;
  try {
    // Force the format so SetImageInfo routes the blob to the JP2 coder even if
    // the fuzzer mutates the magic bytes; ReadJP2Image then picks J2K vs JP2
    // from the codestream signature itself.
    image.magick("J2K");

    // Configure the scene-selection branch: image_info->number_scenes and
    // image_info->scene both non-zero makes ReadJP2Image call
    // opj_get_decoded_tile((scene)-1) instead of opj_decode.
    // Magick++ maps subImage -> scene and subRange -> number_scenes.
    image.subImage(static_cast<unsigned int>(scene_sel));
    image.subRange(static_cast<unsigned int>(scene_count));

    image.read(blob);
  } catch (Magick::Exception &) {
    return 0;
  } catch (std::exception &) {
    return 0;
  }

  return 0;
}

#include "travis.cc"