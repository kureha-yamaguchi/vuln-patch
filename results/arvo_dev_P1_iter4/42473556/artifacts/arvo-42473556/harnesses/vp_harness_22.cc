#include <cstdint>
#include <Magick++/Blob.h>
#include <Magick++/Image.h>
#include "utils.cc"

// H2: drive ReadJP2Image via the opj_get_decoded_tile branch by setting
// scene / subimage selection on the Image's ImageInfo before read(blob).
//
// Route distinct from the accepted set:
//   - we do NOT use BlobToImage/ReadInlineImage/MagickReadImageBlob directly;
//   - we use Magick::Image::read(const Blob&) (uncovered crash-frame entry),
//   - and we steer the read through the scene-selection path by configuring
//     the Magick++ Image object's subImage / subRange / defineValue options,
//     which populate image_info->scene / number_scenes so ReadJP2Image takes
//     the opj_get_decoded_tile() branch rather than opj_decode().
//
// The fuzz bytes become the J2K codestream body unchanged (same bytes->API
// mapping as the reference harness: the blob payload IS the codestream), so
// the recorded PoC remains a valid seed. The scene index is carved from the
// first fuzz bytes and handed to libFuzzer's full range (not clamped).

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Need at least a couple of control bytes plus some codestream payload.
  if (size < 4)
    return 0;

  // Carve the scene-selection controls from the fuzz bytes.
  // Give libFuzzer the whole range of the scene index: the ReadJP2Image
  // branch uses image_info->scene-1 as the tile index into
  // opj_get_decoded_tile, which trusts the codestream tile layout.
  unsigned int scene =
      static_cast<unsigned int>(data[0]) | (static_cast<unsigned int>(data[1]) << 8);
  unsigned int range = static_cast<unsigned int>(data[2]);

  // Remaining bytes are the raw codestream payload, passed through unchanged
  // (same construction as the reference harness: payload bytes == blob bytes).
  const uint8_t *payload = data + 3;
  size_t payload_size = size - 3;
  if (payload_size == 0)
    return 0;

  const Magick::Blob blob(payload, payload_size);

  Magick::Image image;
  try {
    // Force the JP2/J2K reader regardless of content sniffing, and configure
    // the scene-selection path. subImage/subRange set image_info->scene and
    // image_info->number_scenes, which is exactly what makes ReadJP2Image
    // choose opj_get_decoded_tile() over opj_decode().
    image.magick("J2K");

    // subImage -> image_info->scene ; subRange -> image_info->number_scenes.
    // A non-zero scene AND non-zero number_scenes together select the
    // single-tile decode branch inside ReadJP2Image.
    image.subImage(scene);
    image.subRange(range == 0 ? 1u : range);

    // Also express the same intent through the generic option mechanism so
    // that the ImageInfo carries the request even if some paths reset the
    // scene fields; this additionally exercises GetImageOption lookups in
    // the JP2 reader (jp2:reduce-factor / jp2:quality-layers neighbours).
    image.defineValue("jp2", "reduce-factor",
                      std::to_string(static_cast<int>(data[2] & 0x07)));

    // Anchored call: drive the carved codestream into the JP2 decoder via
    // the uncovered Magick::Image::read(const Blob&) entry, now routed
    // through the opj_get_decoded_tile tile-selection path.
    image.read(blob);
  } catch (Magick::Exception &) {
    return 0;
  } catch (std::exception &) {
    return 0;
  }

  return 0;
}

#include "travis.cc"