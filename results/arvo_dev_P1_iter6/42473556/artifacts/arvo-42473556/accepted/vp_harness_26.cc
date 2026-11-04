#include <cstdint>
#include <Magick++/Blob.h>
#include <Magick++/Image.h>
#include "utils.cc"

#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>

// Drive the JP2/J2K coder region through the Magick++ C++ Image::read(const Blob&)
// entry point (not yet exercised by the accepted set, which uses the MagickWand
// C API). Route H4: force the JPT codec branch and set jp2:reduce-factor so that
// cp_reduce scaling of tile-component dimensions is applied without revalidation,
// reaching the same opj_alloc_tile_component_data trust assumption.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Need at least 1 byte to carve the reduce-factor; the rest is the codestream.
  if (size < 2)
    return 0;

  // Carve the controlling field explicitly from the fuzz bytes and give the
  // fuzzer the whole range (do NOT clamp to a "safe" value) — this is the
  // attacker-controlled cp_reduce that scales tile-component extents.
  unsigned int reduce_factor = data[0];
  // Second byte feeds quality-layers, also header-driven and unchecked.
  unsigned int quality_layers = data[1];

  const uint8_t *payload = data + 2;
  size_t payload_size = size - 2;
  if (payload_size == 0)
    return 0;

  // Anchor: the PoC is a raw J2K codestream (ff 4f ff 51 ...). The JPT codec
  // branch in ReadJP2Image accepts this same codestream body, so splicing the
  // fuzzer-supplied bytes straight in (no re-encoding, no length prefix) keeps
  // the recorded PoC a valid seed while steering it into the JPT dialect.
  const Magick::Blob blob(payload, payload_size);

  char reduce_str[32];
  char layers_str[32];
  (void) snprintf(reduce_str, sizeof(reduce_str), "%u", reduce_factor);
  (void) snprintf(layers_str, sizeof(layers_str), "%u", quality_layers);

  try {
    Magick::Image image;

    // Select the JPT codec branch: ReadJP2Image does
    //   if (LocaleCompare(image_info->magick,"JPT") == 0)
    //     jp2_codec=opj_create_decompress(OPJ_CODEC_JPT);
    // Setting the image's magick drives the decoder dispatch down this path.
    image.magick("JPT");

    // Set the attacker-controlled scaling options that feed cp_reduce / cp_layer
    // in ReadJP2Image via GetImageOption("jp2:reduce-factor"/"jp2:quality-layers").
    // defineValue() maps to image options (SetImageOption) read by the coder.
    image.defineValue("jp2", "reduce-factor", reduce_str);
    image.defineValue("jp2", "quality-layers", layers_str);

    // Now drive the same bytes through the C++ read entry — a route the accepted
    // set does not take — into BlobToImage -> ReadImage -> ReadJP2Image.
    image.read(blob);

    // If decode somehow succeeds, touch pixels to force cache realization; this
    // keeps post-anchor work meaningful on the fixed build.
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