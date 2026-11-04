#include <cstdint>

#include <Magick++/Blob.h>
#include <Magick++/Image.h>

#include "utils.cc"

// H4: reach ReadJP2Image via the Magick++ Image API with magick forced to
// 'JPT' (OPJ_CODEC_JPT) and the jp2:reduce-factor / jp2:quality-layers options
// set to attacker-controlled values. This is a distinct public entry point
// (Magick::Image::magick() + Magick::Image::defineValue()/read(Blob)) and a
// distinct codec/option path (JPT + cp_reduce scaling) that no accepted
// harness drives, so the tile-component allocation in opj_alloc_tile_component_data
// is reached with reduce-factor-scaled, unvalidated dimensions.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Need at least two control bytes for reduce-factor and quality-layers.
  if (size < 2) {
    return 0;
  }

  // Carve controlling fields from the fuzz input; give libFuzzer the whole
  // range (do not clamp to "safe" values).
  const unsigned int reduce_factor = (unsigned int) data[0];
  const unsigned int quality_layers = (unsigned int) data[1];

  // Remainder is the codestream body (the recorded J2K PoC flows here with a
  // 2-byte prefix that the fuzzer learns to shape).
  const uint8_t *payload = data + 2;
  const size_t payload_size = size - 2;
  if (payload_size == 0) {
    return 0;
  }

  const Magick::Blob blob(payload, payload_size);

  Magick::Image image;
  try {
    // Force the JPT codec branch in ReadJP2Image via the magick string.
    image.magick("JPT");

    // Set the jp2:reduce-factor / jp2:quality-layers options that
    // ReadJP2Image pulls through GetImageOption and feeds into cp_reduce /
    // cp_layer before the tile-component allocation.
    {
      char buf[32];
      snprintf(buf, sizeof(buf), "%u", reduce_factor);
      image.defineValue("jp2", "reduce-factor", std::string(buf));
    }
    {
      char buf[32];
      snprintf(buf, sizeof(buf), "%u", quality_layers);
      image.defineValue("jp2", "quality-layers", std::string(buf));
    }

    // Drive the fuzzed bytes through the JPT/J2K decode path.
    image.read(blob);
  } catch (Magick::Exception &e) {
    return 0;
  } catch (std::exception &e) {
    return 0;
  }

  return 0;
}

#include "travis.cc"