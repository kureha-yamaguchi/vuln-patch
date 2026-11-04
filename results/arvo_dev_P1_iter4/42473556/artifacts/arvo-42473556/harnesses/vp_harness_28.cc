#include <cstdint>
#include <Magick++/Blob.h>
#include <Magick++/Image.h>
#include "utils.cc"

// H2 route: drive the J2K codestream through the single-tile decode mode
// (opj_get_decoded_tile) inside ReadJP2Image by setting scene/number_scenes
// on the ImageInfo via Magick++ Image attributes, rather than the default
// opj_decode path. This exercises a different OpenJPEG entry into the same
// opj_tcd_decode_tile / opj_alloc_tile_component_data allocate-then-read
// assumption. We reach it through a public entry point not used by accepted
// harnesses: Magick::Image::read(Blob&) combined with per-image attribute
// setters (defineValue / subImage / subRange) that configure scene selection.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Need a few header bytes to carve the scene selector, then the codestream.
  if (size < 4) {
    return 0;
  }

  // Carve a scene index from the first 2 bytes. Hand the fuzzer the whole
  // range (no clamping) so it can make image_info->scene inconsistent with
  // the trusted codestream tile count -> opj_get_decoded_tile path.
  unsigned int scene =
      (static_cast<unsigned int>(data[0]) |
       (static_cast<unsigned int>(data[1]) << 8));

  // Remaining bytes are the raw J2K codestream (same bytes-to-API mapping as
  // the reference harness: no re-encoding, no length prefix). The recorded
  // PoC (SOC+SIZ+COD+tile) begins with ff 4f ff 51 ... and will seed this.
  const uint8_t *payload = data + 2;
  size_t payload_size = size - 2;
  if (payload_size == 0) {
    return 0;
  }

  const Magick::Blob blob(payload, payload_size);

  Magick::Image image;
  try {
    // Force the J2K coder regardless of auto-detection.
    image.magick("J2K");

    // Configure single-tile decode selection. In ReadJP2Image the branch
    //   if ((image_info->number_scenes != 0) && (image_info->scene != 0))
    //     jp2_status=opj_get_decoded_tile(...,image_info->scene-1);
    // is taken when both scene and number_scenes are non-zero. Magick++
    // maps subImage()/subRange() onto image_info->scene / number_scenes.
    image.subImage(scene);
    image.subRange(1);

    // Also set the reduce-factor option path (jp2:reduce-factor) from the
    // scene bits, exercising GetImageOption-driven parameters.cp_reduce.
    char reduce[32];
    snprintf(reduce, sizeof(reduce), "%u", scene & 0xF);
    image.defineValue("jp2", "reduce-factor", reduce);

    // Anchor: drive the configured ImageInfo through the JP2 decoder.
    image.read(blob);
  } catch (Magick::Exception &) {
    return 0;
  } catch (std::exception &) {
    return 0;
  }
  return 0;
}

#include "travis.cc"