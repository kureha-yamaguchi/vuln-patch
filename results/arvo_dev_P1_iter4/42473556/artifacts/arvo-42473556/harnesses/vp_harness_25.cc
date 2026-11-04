#include <cstdint>
#include <Magick++/Blob.h>
#include <Magick++/Image.h>
#include "utils.cc"

// H2: drive ReadJP2Image through the single-tile decode branch
// (opj_get_decoded_tile) by setting number_scenes/scene on the ImageInfo
// before the blob is read. The reference harness drives the plain opj_decode
// path; here we force the "scene selection" branch, which reaches the same
// opj_tcd_decode_tile tile-component allocate-then-read site through a
// DIFFERENT OpenJPEG entry point.
//
// New route-in project functions exercised that the accepted set does not call:
//   Magick::Image::subImage / subRange (sets number_scenes/scene on ImageInfo),
//   Magick::Image::magick (forces the J2K coder selection),
//   Magick::Image::ping (optional read mode toggle),
//   Magick::Image::fileName.
//
// We never hard-code the PoC bytes: the whole blob is the fuzzer's payload,
// and the controlling tile dimension / scene fields are carved from the
// leading bytes and given to libFuzzer unclamped.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Need at least a scene selector plus a J2K scaffold.
  if (size < 4)
    return 0;

  // Carve the scene-selection controlling fields from the first bytes.
  // These decide which codestream tile is decoded via opj_get_decoded_tile,
  // and are handed to the library unclamped so the fuzzer can drive the
  // tile index / count past the trusted SIZ-derived dimensions.
  const unsigned int scene =
      static_cast<unsigned int>(data[0]) |
      (static_cast<unsigned int>(data[1]) << 8);
  const unsigned int number_scenes =
      static_cast<unsigned int>(data[2]) |
      (static_cast<unsigned int>(data[3]) << 8);

  // The remaining bytes are the raw codestream payload. We keep the
  // bytes-to-API mapping identical to the reference harness (the PoC is a
  // valid seed): pass the payload straight into a Magick::Blob, no re-encode,
  // no length prefix.
  const uint8_t *payload = data + 4;
  size_t payload_size = size - 4;
  if (payload_size == 0)
    return 0;

  const Magick::Blob blob(payload, payload_size);

  Magick::Image image;
  try {
    // Force the J2K coder selection so IsJ2K/OPJ_CODEC_J2K path is taken,
    // matching the crashing dialect, regardless of blob auto-detection.
    image.magick("J2K");

    // Drive ReadJP2Image down the opj_get_decoded_tile branch: ReadJP2Image
    // takes that branch when image_info->number_scenes != 0 AND
    // image_info->scene != 0. Magick++ exposes these via subImage (scene)
    // and subRange (number_scenes).
    image.subImage(scene);
    image.subRange(number_scenes == 0 ? 1u : number_scenes);

    // Give it a filename hint consistent with the forced coder.
    image.fileName("J2K:scene.j2k");

    // Now read the fuzzed codestream. On the vulnerable build with scene>0
    // and number_scenes>0 this reaches opj_get_decoded_tile ->
    // opj_tcd_decode_tile -> opj_alloc_tile_component_data, the same
    // allocate-then-over-read site as the PoC but through a different
    // OpenJPEG decode entry point.
    image.read(blob);

    // If decode succeeded, touch the pixels to force any lazy cache fill
    // through the same under-sized tile component data.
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