#include <cstdint>
#include <Magick++/Blob.h>
#include <Magick++/Image.h>
#include "utils.cc"

// H1 route: drive the SAME JP2/J2K codestream into ReadJP2Image through the
// tile-decode branch (opj_get_decoded_tile), which is only taken when
// image_info->number_scenes and image_info->scene are both non-zero.
//
// The reference / already-accepted harnesses reach ReadJP2Image via
// BlobToImage with the default scene=0 path, which inside ReadJP2Image takes
// the opj_decode() branch. Here we instead select a subimage/scene via the
// Magick++ public API (Image::subImage / Image::subRange, which map to
// image_info->scene / number_scenes). That forces ReadJP2Image to call
// opj_get_decoded_tile() instead of opj_decode(), producing a tile-sized
// per-component buffer that is still indexed with the full-image
// columns/rows geometry in the pixel-copy loop -- the same root cause, a
// different OpenJPEG entry point and a different Magick++ public call path
// (subImage/subRange) that no accepted harness exercises.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Need a few header bytes to carve scene selection + still leave a payload.
  if (size < 8)
    return 0;

  // Carve scene-selection controls from the first bytes. Give libFuzzer the
  // full range so it can drive opj_get_decoded_tile with arbitrary tile
  // indices (scene-1 becomes the requested tile number inside the coder).
  // Keep scene >= 1 so the tile-decode branch is definitely taken.
  unsigned int sub_image =
      (static_cast<unsigned int>(data[0]) |
       (static_cast<unsigned int>(data[1]) << 8));
  unsigned int sub_frames =
      (static_cast<unsigned int>(data[2]) |
       (static_cast<unsigned int>(data[3]) << 8));

  // Ensure we land in the scene branch: scene != 0 && number_scenes != 0.
  if (sub_image == 0)
    sub_image = 1;
  if (sub_frames == 0)
    sub_frames = 1;

  // The remaining bytes are the raw codestream, passed verbatim as a blob,
  // exactly as the reference harness constructs its blob (no re-encoding,
  // no length prefix). The PoC's SIZ/COD/QCD/SOT bytes flow straight through.
  const uint8_t *payload = data + 4;
  size_t payload_len = size - 4;

  const Magick::Blob blob(payload, payload_len);

  Magick::Image image;
  try {
    // Force the coder to treat these bytes as a raw J2K codestream so the
    // SIZ marker (ff 51) in the payload is honoured directly and the
    // subsampling / origin fields drive the component geometry.
    image.magick("J2K");

    // Public Magick++ entry points that set image_info->scene and
    // image_info->number_scenes -- these select the tile-decode branch in
    // ReadJP2Image. Neither is called by any accepted harness.
    image.subImage(sub_image);
    image.subRange(sub_frames);

    // Anchored call: same bytes-to-API mapping as the reference harness
    // (read a Blob), but now routed through the scene/tile-decode path.
    image.read(blob);

    // If decode somehow succeeded, touch geometry so any lazily-decoded
    // pixel access is forced.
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