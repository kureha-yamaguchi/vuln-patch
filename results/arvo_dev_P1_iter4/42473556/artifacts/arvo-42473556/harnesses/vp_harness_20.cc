#include <cstdint>

#include <Magick++/Blob.h>
#include <Magick++/Image.h>

#include "utils.cc"

// H2: drive ReadJP2Image through the single-tile decode mode
// (opj_get_decoded_tile) by requesting a scene via Magick::Image attributes
// before read(). The raw J2K codestream (SOC+SIZ...) is the anchored input,
// spliced with fuzzer-owned tile-dimension fields; the scene request is what
// steers the reader onto the opj_get_decoded_tile branch instead of opj_decode.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // We carve a scene index from the first bytes, then treat the remainder as a
  // raw J2K codestream. The PoC (SOC marker 0xFF 0x4F ...) remains a valid seed:
  // after a mutation drops the leading carve bytes, the body is still the J2K
  // codestream and IsJ2K() picks OPJ_CODEC_J2K just as before.

  if (size < 2) {
    return 0;
  }

  // scene selector: let the fuzzer drive the full range; only non-zero scene
  // together with number_scenes!=0 selects the opj_get_decoded_tile path.
  const unsigned int scene = static_cast<unsigned int>(data[0]) |
                             (static_cast<unsigned int>(data[1]) << 8);

  const uint8_t *body = data + 2;
  const size_t body_size = size - 2;
  if (body_size == 0) {
    return 0;
  }

  // The codestream bytes go straight into a Blob, exactly as the reference
  // harness hands bytes to Magick::Image::read(const Blob&) — no re-encoding.
  const Magick::Blob blob(body, body_size);

  Magick::Image image;
  try {
    // Request a specific scene/subimage. Magick++ maps subImage()/subRange()
    // onto image_info->scene / image_info->number_scenes, which is precisely
    // the condition ReadJP2Image tests:
    //   if ((image_info->number_scenes != 0) && (image_info->scene != 0))
    //     jp2_status=opj_get_decoded_tile(...)
    // so this drives the alternate (single-tile) OpenJPEG decode entry that
    // reaches the same opj_alloc_tile_component_data / opj_tcd_decode_tile
    // allocate-then-read machinery named in the crash.
    image.subImage(scene);
    image.subRange(1);

    image.read(blob);
  } catch (Magick::Exception &) {
    return 0;
  } catch (std::exception &) {
    return 0;
  }

  return 0;
}

#include "travis.cc"