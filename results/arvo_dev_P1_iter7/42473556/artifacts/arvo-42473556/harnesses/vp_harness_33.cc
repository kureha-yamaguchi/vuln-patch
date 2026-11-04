#include <cstdint>
#include <Magick++/Blob.h>
#include <Magick++/Image.h>
#include "utils.cc"

// Route: drive the JP2/J2K codestream into ReadJP2Image through a DIFFERENT
// public entry point and a DIFFERENT decode mode than the accepted set uses.
//
// The accepted harnesses reach ReadJP2Image via BlobToImage / ReadImage /
// MagickReadImageBlob with the default (opj_decode) path. This harness instead:
//   * uses the Magick++ C++ entry point Magick::Image::read(const Blob&)
//     (listed as "not yet exercised"),
//   * and, crucially, selects the tile-decode branch inside ReadJP2Image by
//     setting subImage()/subRange() on the Image's ImageInfo. That makes
//     image_info->scene / number_scenes non-zero, so the coder takes the
//     opj_get_decoded_tile() path (H1) instead of opj_decode(). That path
//     produces a tile-sized component buffer whose geometry does not match the
//     columns/rows-based index arithmetic in the pixel copy loop — the same
//     root cause, reached through a code route the opj_decode fix may not cover.
//
// The fuzzer owns the SIZ subsampling / tile-size / origin bytes via the raw
// blob, so it can violate the geometry assumption freely.

static void init_once() {
  static bool done = false;
  if (!done) {
    done = true;
    // Magick++ initialises MagickCore lazily on first Image construction;
    // nothing extra required here.
  }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  init_once();

  if (size < 4)
    return 0;

  // Carve a scene/subimage selector from the first byte so libFuzzer can
  // explore different tile indices on the tile-decode branch. Give it the full
  // range (do not clamp to a "safe" value) so inconsistent tile selections are
  // reachable.
  unsigned int scene = (unsigned int) data[0];

  // The remaining bytes are the JP2/J2K codestream, passed verbatim (same
  // bytes-to-API mapping the reference harness uses for the blob payload).
  // The PoC begins with the J2K SOC/SIZ markers (ff 4f ff 51 ...), so feeding
  // the whole remainder as-is keeps the recorded seed valid while the fuzzer
  // mutates the SIZ subsampling, origin and tile-size fields.
  const uint8_t *payload = data + 1;
  size_t payload_len = size - 1;

  if (payload_len == 0)
    return 0;

  const Magick::Blob blob(payload, payload_len);

  Magick::Image image;
  try {
    // Force the codec interpretation to the raw J2K/JP2 coder so SetImageInfo's
    // magick detection (which keys on the leading SOC marker) consistently
    // selects ReadJP2Image regardless of mutation of later bytes.
    image.magick("J2K");

    // Select the tile-decode branch: setting a sub-image / sub-range populates
    // ImageInfo->scene and ImageInfo->number_scenes, which ReadJP2Image reads
    // to choose opj_get_decoded_tile() over opj_decode(). This is the H1 route.
    image.subImage(scene);
    image.subRange(1);

    // Public C++ entry point not exercised by the accepted set:
    // Magick::Image::read(const Blob&) -> BlobToImage -> ReadImage -> ReadJP2Image.
    image.read(blob);

    // If decode succeeded, touch geometry to force the pixel cache / any lazy
    // work — keeps the route "real" on the fixed build.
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