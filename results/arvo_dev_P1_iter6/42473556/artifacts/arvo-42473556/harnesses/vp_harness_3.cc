#include <cstdint>
#include <Magick++/Blob.h>
#include <Magick++/Image.h>
#include "utils.cc"
#include "travis.cc"

// H4: Drive ReadJP2Image via the JPT codec branch with a nonzero
// jp2:reduce-factor option. Unlike the reference harness (which lets
// SetImageInfo/magic-sniff pick the codec and uses the generic read),
// this harness explicitly:
//   - forces image_info->magick = "JPT" so opj_create_decompress(OPJ_CODEC_JPT)
//     is selected,
//   - sets the "jp2:reduce-factor" image option to an attacker-controlled
//     value (parameters.cp_reduce) carved from the fuzz bytes,
//   - sets "jp2:quality-layers" (parameters.cp_layer) from the fuzz bytes,
// so the tile-component allocation in tcd.c is driven through the JPT path
// with reduce-factor scaling applied to the (unvalidated) header dimensions.
//
// The remaining fuzz bytes are spliced as the raw codestream body, prefixed
// with the J2K SOC/SIZ magic (ff 4f ff 51) so the stream starts inside the
// right dialect; the PoC seed itself begins with those same bytes, keeping
// it a valid seed while letting mutation vary the SIZ/COD/tile fields that
// control the allocation extent.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Need at least: 1 byte reduce-factor selector + 1 byte quality-layers.
  if (size < 2) {
    return 0;
  }

  // Carve the controlling header fields. Give libFuzzer the full range of
  // reduce-factor / quality-layers values rather than clamping to "safe"
  // ones: these feed cp_reduce / cp_layer which rescale the decoded extent.
  const unsigned int reduce_factor = static_cast<unsigned int>(data[0]);
  const unsigned int quality_layers = static_cast<unsigned int>(data[1]);

  const uint8_t *body = data + 2;
  const size_t body_size = size - 2;

  // Build the JPT/J2K codestream body. Emit the fixed SOC marker (ff 4f) so
  // the stream is a raw codestream in the dialect the JPT decoder consumes,
  // then splice the fuzz bytes (which carry the SIZ/COD/tile fields that
  // determine the tile-component allocation extent).
  static const uint8_t kSOC[2] = {0xff, 0x4f};

  // Only prepend SOC if the fuzzer hasn't already produced it (lets the PoC
  // seed, which already starts ff 4f ff 51, flow through unchanged after the
  // 2-byte prefix is consumed).
  Magick::Blob blob;
  if (body_size >= 2 && body[0] == 0xff && body[1] == 0x4f) {
    blob.update(body, body_size);
  } else {
    // Concatenate SOC + body.
    const size_t total = sizeof(kSOC) + body_size;
    uint8_t *buf = reinterpret_cast<uint8_t *>(malloc(total ? total : 1));
    if (buf == nullptr) {
      return 0;
    }
    memcpy(buf, kSOC, sizeof(kSOC));
    if (body_size) {
      memcpy(buf + sizeof(kSOC), body, body_size);
    }
    blob.update(buf, total);
    free(buf);
  }

  Magick::Image image;
  try {
    // Force the JPT codec branch in ReadJP2Image.
    image.magick("JPT");

    // Drive the reduce-factor / quality-layer scaling of dimensions that
    // this variant targets (parameters.cp_reduce / parameters.cp_layer).
    char value[32];
    snprintf(value, sizeof(value), "%u", reduce_factor);
    image.defineValue("jp2", "reduce-factor", value);

    snprintf(value, sizeof(value), "%u", quality_layers);
    image.defineValue("jp2", "quality-layers", value);

    // Route into BlobToImage -> ReadImage -> ReadJP2Image with magick="JPT".
    image.read(blob);
  } catch (Magick::Exception &) {
    return 0;
  } catch (std::exception &) {
    return 0;
  }
  return 0;
}