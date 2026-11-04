#include <cstdint>
#include <Magick++/Blob.h>
#include <Magick++/Image.h>
#include "utils.cc"

// H2 route: drive the J2K tile-component allocate-then-read path through the
// single-tile decode branch (opj_get_decoded_tile) instead of opj_decode.
// ReadJP2Image takes that branch only when image_info->number_scenes != 0 AND
// image_info->scene != 0, which in Magick++ is controlled via the
// subImage/subRange properties on the Image object's imageInfo(). We set those
// BEFORE read(), so the decoder reaches opj_tcd_decode_tile through the
// opj_get_decoded_tile entry — a different OpenJPEG call than the PoC path.
//
// This is a NEW route: no accepted harness sets subImage/subRange, and the
// crash stack (if any) enters opj_get_decoded_tile rather than opj_decode.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Carve a scene selector from the first bytes, give the fuzzer the full
  // range so a mismatched tile index can be requested against trusted SIZ dims.
  if (size < 4) {
    return 0;
  }

  // scene index (1-based inside ReadJP2Image; it subtracts 1 before
  // opj_get_decoded_tile). Full 16-bit range, unclamped.
  uint16_t scene = static_cast<uint16_t>(data[0] | (data[1] << 8));
  // A small positive number of scenes so (number_scenes != 0 && scene != 0).
  uint16_t range = static_cast<uint16_t>(data[2] | (data[3] << 8));

  // The remaining bytes are the raw codestream payload — passed unchanged,
  // exactly like the reference harness turns bytes into a Blob, so the recorded
  // PoC (minus the 4-byte header we consume) is still a valid seed and the
  // SOC+SIZ+COD+tile scaffold is owned by the fuzzer.
  const uint8_t *payload = data + 4;
  size_t payload_size = size - 4;
  if (payload_size == 0) {
    return 0;
  }

  const Magick::Blob blob(payload, payload_size);

  Magick::Image image;
  try {
    // Configure single-tile / scene-selection mode on this image's imageInfo
    // BEFORE reading. subImage maps to image_info->scene and subRange maps to
    // image_info->number_scenes in MagickCore, which is precisely the condition
    // ReadJP2Image checks to take the opj_get_decoded_tile branch.
    //
    // scene must be non-zero to enter the branch; keep it non-zero while still
    // letting the fuzzer drive which tile index is requested.
    size_t sceneSel = static_cast<size_t>(scene) + 1u;
    size_t rangeSel = static_cast<size_t>(range) + 1u;

    image.subImage(sceneSel);
    image.subRange(rangeSel);

    image.read(blob);
  } catch (Magick::Exception &) {
    return 0;
  } catch (std::exception &) {
    return 0;
  }
  return 0;
}

#include "travis.cc"