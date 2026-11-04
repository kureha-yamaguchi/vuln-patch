#include <cstdint>
#include <Magick++/Blob.h>
#include <Magick++/Image.h>
#include "utils.cc"

// H1: Reach ReadJP2Image through the scene/number-scenes subimage path, which
// takes the opj_get_decoded_tile() branch instead of opj_decode(). This is a
// different route into the same coder: we use Magick::Image::read(Blob) — a
// region entry point no accepted harness calls — after configuring the
// ImageInfo so that image_info->number_scenes and image_info->scene are set,
// forcing the tile-decode branch. The fuzzer owns the JP2/J2K SIZ subsampling
// and tile-size bytes, so the per-component tile buffer geometry diverges from
// the columns/rows index arithmetic exactly as in the root-cause statement,
// but via opj_get_decoded_tile rather than opj_decode.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Need at least a couple of control bytes plus a minimal codestream.
  if (size < 3) {
    return 0;
  }

  // Carve a scene index from the first byte so libFuzzer drives the
  // subimage selection across its whole range (do not clamp to a safe value).
  // scene-1 is passed to opj_get_decoded_tile as the tile index.
  const unsigned int scene = static_cast<unsigned int>(data[0]) + 1u;

  // Remaining bytes are the raw JP2/J2K codestream, passed verbatim so the
  // recorded PoC (SIZ+COD+QCD+SOT starting with ff 4f ff 51 ...) remains a
  // valid seed with the same bytes-to-API mapping the reference harness uses.
  const uint8_t *payload = data + 1;
  const size_t payload_size = size - 1;

  const Magick::Blob blob(payload, payload_size);

  Magick::Image image;
  try {
    // Force the J2K coder so the raw codestream (which starts with the SOC/SIZ
    // markers rather than a JP2 box wrapper) is dispatched to ReadJP2Image.
    image.magick("J2K");

    // Select a subimage/scene: this sets image_info->scene and
    // image_info->number_scenes, which makes ReadJP2Image take the
    // opj_get_decoded_tile() tile-decode branch instead of opj_decode().
    image.subImage(scene);
    image.subRange(1);

    // Drive the fuzzed codestream into the region through the C++ public
    // entry point Magick::Image::read(const Blob &), which is a region
    // function not exercised by any accepted harness.
    image.read(blob);
  } catch (Magick::Exception &) {
    return 0;
  } catch (std::exception &) {
    return 0;
  }
  return 0;
}

#include "travis.cc"