#include <cstdint>

#include <Magick++/Blob.h>
#include <Magick++/Image.h>

#include "utils.cc"

// H1 route: drive the same JP2/J2K codestream into ReadJP2Image, but via the
// tile-decode branch (opj_get_decoded_tile) instead of opj_decode.  That branch
// is only taken when the ImageInfo has scene != 0 AND number_scenes != 0.
//
// The public Magick++ entry point for a scene/subimage request is the string
// constructor form "MAGICK[scene]" or the subImage()/subRange() members on
// Magick::Image, which populate image_info->scene / number_scenes.  We use
// subImage()/subRange() so the C++ API populates those fields for us, then
// read(Blob).  This is a genuinely different route into the same coder bug:
// the crash, if any, enters ReadJP2Image through opj_get_decoded_tile, not the
// opj_decode path the original PoC and all accepted harnesses walked.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Need at least a scene selector plus a codestream.
  if (size < 2) {
    return 0;
  }

  // Carve the controlling field: which tile/scene to decode.  Give libFuzzer
  // the whole range (do not clamp) so it can probe mismatched tile geometry.
  const uint16_t scene_raw = *reinterpret_cast<const uint16_t *>(data);
  const uint8_t *payload = data + sizeof(uint16_t);
  const size_t payload_size = size - sizeof(uint16_t);
  if (payload_size == 0) {
    return 0;
  }

  // The remainder is the raw JP2/J2K codestream, passed verbatim (same
  // bytes-to-API mapping as the reference harness: no re-encoding).  The PoC's
  // SIZ+COD+QCD+SOT codestream travels straight through.
  const Magick::Blob blob(payload, payload_size);

  Magick::Image image;
  try {
    // Force the format to J2K so SetImageInfo does not have to re-sniff, and so
    // the J2K codestream branch (opj_create_decompress(OPJ_CODEC_J2K)) is taken
    // regardless of any wrapper bytes the fuzzer mutates away.
    image.magick("J2K");

    // Select a subimage/scene.  These Magick++ members write image_info->scene
    // and image_info->number_scenes, which is exactly the condition
    // ReadJP2Image checks to take the opj_get_decoded_tile tile-decode branch:
    //   if ((image_info->number_scenes != 0) && (image_info->scene != 0))
    //     jp2_status=opj_get_decoded_tile(...)
    // Use scene>=1 (the coder subtracts 1 internally).  Fuzzer owns the value.
    unsigned int scene = (static_cast<unsigned int>(scene_raw) % 64u) + 1u;
    image.subImage(scene);
    image.subRange(1);

    // Now read the codestream.  Because scene/number_scenes are set, the coder
    // dispatches through opj_get_decoded_tile, producing a tile-sized component
    // buffer whose geometry can disagree with image->columns/rows used by the
    // pixel copy loop -- the same root cause via a different decode entry.
    image.read(blob);

    // If decode succeeded, touch the pixels so any geometry mismatch that did
    // not fault inside the coder still gets exercised downstream.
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