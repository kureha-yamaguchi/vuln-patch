#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>

#include <Magick++/Blob.h>
#include <Magick++/Image.h>

#include "utils.cc"

// H5 route, taken through the Magick++ C++ public entry point
// Magick::Image::read(const Blob&)  ->  BlobToImage -> ReadImage -> ReadJP2Image
//
// The accepted harnesses reach the region only via the MagickWand C API
// (NewMagickWand / MagickReadImageBlob). None of them calls the Magick++
// Image::read(Blob) entry, which is the PoC's own frame #3 and is listed as
// "not yet exercised". We open that route, and additionally drive the
// root-cause control field jp2:reduce-factor (cp_reduce) which scales the
// tile-component dimensions fed to opj_alloc_tile_component_data without
// revalidation. We give libFuzzer the full range of that field.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size < 2)
    return 0;

  // Carve the reduce-factor from the first byte (full 0..255 range, unclamped).
  // This is one of the attacker-controlled fields in the root-cause statement:
  // cp_reduce scales the per-tile component extent used for allocation.
  unsigned int reduce = (unsigned int)data[0];

  // Carve a quality-layers value from the second byte (also root-cause input:
  // cp_layer). Give libFuzzer the whole range.
  unsigned int layers = (unsigned int)data[1];

  // The remainder of the fuzz input is the raw codestream payload, passed
  // through verbatim with NO re-encoding and NO length prefix, so the recorded
  // 87-byte J2K PoC (ff 4f ff 51 ...) remains a valid seed: the mutated tail
  // bytes become the SIZ/COD/SOT fields that size the tile-component buffer.
  const uint8_t *payload = data + 2;
  size_t payload_size = size - 2;
  if (payload_size == 0)
    return 0;

  const Magick::Blob blob(payload, payload_size);

  Magick::Image image;
  try {
    // Coerce the decoder to the raw J2K dialect of the PoC regardless of the
    // mutated magic bytes, so the fuzzer starts inside the right branch.
    image.magick("J2K");

    // Feed the root-cause control fields through the Magick++ option layer.
    // These land in ImageInfo options and are read by ReadJP2Image via
    // GetImageOption("jp2:reduce-factor") / ("jp2:quality-layers"), setting
    // parameters.cp_reduce / cp_layer before opj_setup_decoder. This is a
    // code path the wand-based harnesses do not drive.
    image.defineValue("jp2", "reduce-factor", std::to_string(reduce));
    image.defineValue("jp2", "quality-layers", std::to_string(layers));

    // The anchored call: BlobToImage reached through the Magick++ C++ entry
    // point (frame #3 of the original report), a route no accepted harness
    // takes. On the vulnerable build this reproduces the known crash along a
    // new path; on the fixed build the whole harness runs and the fuzzer
    // explores the reduce/quality-layer field space from here.
    image.read(blob);
  } catch (Magick::Exception &) {
    return 0;
  } catch (std::exception &) {
    return 0;
  }

  return 0;
}

#include "travis.cc"