#include <cstdint>
#include <Magick++/Blob.h>
#include <Magick++/Image.h>
#include "utils.cc"

// H1: ReadJP2Image via the opj_get_decoded_tile path.
//
// Root cause: the JP2 decode path trusts header-declared tile/component
// geometry when sizing opj_alloc_tile_component_data and then indexing it.
// The originally reported crash reached opj_tcd_decode_tile through
// opj_decode(); this harness forces the SIBLING route through
// opj_get_decoded_tile(), which ReadJP2Image takes when
//   image_info->number_scenes != 0 && image_info->scene != 0.
//
// In Magick++ those two ImageInfo fields are driven by the subimage range:
//   image_info->scene          <- Image::subImage()
//   image_info->number_scenes  <- Image::subRange()
//
// We carve the scene index from the first fuzz bytes and give libFuzzer the
// whole 32-bit range (NO clamping) so that the per-scene tile-decode route
// sees tile indices inconsistent with the header-declared tile layout.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Need a few bytes for the scene controls, plus a codestream payload.
  if (size < 8)
    return 0;

  // Carve the scene index (-> image_info->scene) and the number of scenes
  // (-> image_info->number_scenes). Both must be non-zero for ReadJP2Image to
  // take the opj_get_decoded_tile branch; we add 1 to the carved value so a
  // zero carve still lands on a valid-but-possibly-out-of-range tile index,
  // and we DO NOT clamp the upper end — that is the controlling field.
  uint32_t scene_raw =
      (uint32_t)data[0] | ((uint32_t)data[1] << 8) |
      ((uint32_t)data[2] << 16) | ((uint32_t)data[3] << 24);
  uint32_t range_raw =
      (uint32_t)data[4] | ((uint32_t)data[5] << 8) |
      ((uint32_t)data[6] << 16) | ((uint32_t)data[7] << 24);

  // scene must be >= 1 (ReadJP2Image computes image_info->scene-1 as the tile
  // index passed to opj_get_decoded_tile). Keep it full-range apart from the
  // +1 floor so the per-scene tile index can exceed the real tile count.
  size_t scene = (size_t)scene_raw + 1u;
  // number_scenes just has to be non-zero to enter the branch; give it a
  // non-zero value derived from the fuzzer.
  size_t number = (size_t)range_raw | 1u;

  // Remaining bytes are the raw codestream payload (same bytes-to-API mapping
  // as the reference harness: construct a Blob directly, no re-encoding, no
  // length prefix). The recorded 87-byte PoC flows straight through here when
  // the fuzzer prepends a scene header during mutation.
  const Magick::Blob blob(data + 8, size - 8);

  Magick::Image image;
  try {
    // Force the JP2/J2K decoder regardless of what SetImageInfo guesses, so
    // the raw codestream reaches ReadJP2Image. The PoC starts with ff 4f ff 51
    // (SOC + SIZ), i.e. a bare J2K codestream.
    image.magick("J2K");

    // Drive the per-scene tile-decode route: these set the ImageInfo fields
    // ReadJP2Image keys on to choose opj_get_decoded_tile over opj_decode.
    image.subImage(scene);   // -> image_info->scene
    image.subRange(number);  // -> image_info->number_scenes

    // Anchor: the same decode path the PoC exercises, but now entering the
    // opj_get_decoded_tile branch rather than opj_decode.
    image.read(blob);

    // If decode somehow succeeded, do a little real work so the fixed build
    // exercises downstream state too.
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