#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <Magick++/Blob.h>
#include <Magick++/Image.h>

// Reach the region through the MagickWand C public API (MagickReadImageBlob),
// a different public entry point than Magick++ Image::read / BlobToImage.
// This funnels into ReadImage -> ReadJP2Image via a route no accepted harness
// walks, and additionally sets jp2 reduce-factor/quality-layers options and
// forces the JPT codec branch (H4) through MagickSetImageArtifact.
#include <MagickWand/MagickWand.h>

#include "utils.cc"

using namespace MagickCore;

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Need at least a couple of control bytes plus some payload.
  if (size < 4) {
    return 0;
  }

  // Carve controlling fields from the fuzz bytes; give the fuzzer the full
  // range of the reduce-factor / quality-layers that size the tile-component
  // allocation in openjpeg.
  const uint8_t reduce_byte = data[0];
  const uint8_t layer_byte = data[1];

  const uint8_t *payload = data + 2;
  size_t payload_size = size - 2;

  // Initialise the wand environment once.
  static bool initialized = false;
  if (!initialized) {
    MagickWandGenesis();
    initialized = true;
  }

  MagickWand *wand = NewMagickWand();
  if (wand == (MagickWand *) NULL) {
    return 0;
  }

  // Force the JPT codec branch inside ReadJP2Image and feed the unchecked
  // reduce-factor / quality-layers values that drive tile-component sizing.
  char value[32];

  snprintf(value, sizeof(value), "%u", (unsigned) reduce_byte);
  MagickSetImageArtifact(wand, "jp2:reduce-factor", value);

  snprintf(value, sizeof(value), "%u", (unsigned) layer_byte);
  MagickSetImageArtifact(wand, "jp2:quality-layers", value);

  // Select the JPT codec explicitly so the library takes the
  // opj_create_decompress(OPJ_CODEC_JPT) path.
  MagickSetImageArtifact(wand, "format", "JPT");
  MagickSetFormat(wand, "JPT");

  // Drive the (mutated) PoC bytes through the MagickWand blob-read public API.
  // On the fixed build this whole harness runs and the fuzzer explores from
  // the JPT route; on the vulnerable build the known trust bug is reachable
  // along this previously unexercised entry point.
  MagickReadImageBlob(wand, payload, payload_size);

  DestroyMagickWand(wand);
  return 0;
}

#include "travis.cc"