#include <cstdint>
#include <Magick++/Blob.h>
#include <Magick++/Image.h>
#include "utils.cc"
#include "travis.cc"

#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>

// H1: drive ReadJP2Image through the tile-decode branch
// (image_info->number_scenes != 0 && image_info->scene != 0 ->
// opj_get_decoded_tile) instead of opj_decode. The tile buffer has its own
// geometry, while the pixel loop still indexes comps[i].data using the image
// columns/rows divided by the subsampling factors.
//
// The whole input is passed unmodified as the blob, exactly as the PoC
// expects (it begins with the J2K SOC/SIZ markers ff 4f ff 51). The tile
// selector is derived from the last byte, which stays in the blob too, so
// no byte of the codestream is consumed or re-encoded.

static void readWithScene(const Magick::Blob &blob, size_t scene,
                          size_t range, bool forceJ2K) {
  Magick::Image image;
  try {
    if (forceJ2K)
      image.magick("J2K");
    // subImage -> image_info->scene, subRange -> image_info->number_scenes.
    // Setting both non-zero forces ReadJP2Image down the
    // opj_get_decoded_tile() path (the H1 sibling route).
    image.subImage(scene);
    image.subRange(range);
    image.read(blob);
  } catch (Magick::Exception &) {
    // decode rejected -- not a sanitizer event
  } catch (std::exception &) {
  }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size == 0)
    return 0;

  // Carve a tile index from the fuzz bytes but keep the blob intact: the
  // selector is read from the input without removing it from the codestream,
  // so the recorded PoC remains a valid, verbatim seed.
  size_t scene = (static_cast<size_t>(data[size - 1]) & 0x0fu) + 1u;

  const Magick::Blob blob(data, size);

  // Route 1 (H1): scene-selected tile decode via the JP2 auto-detected codec.
  readWithScene(blob, scene, 1, false);

  // Route 2: same tile-decode branch but force the raw J2K codec so the
  // SIZ marker is parsed directly (opj_create_decompress(OPJ_CODEC_J2K)),
  // a distinct decoder-setup path to the same comps[i].data index arithmetic.
  readWithScene(blob, scene, scene, true);

  return 0;
}