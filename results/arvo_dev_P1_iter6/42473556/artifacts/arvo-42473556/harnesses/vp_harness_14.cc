#include <cstdint>
#include <Magick++/Blob.h>
#include <Magick++/Image.h>
#include "utils.cc"

// Drive the JP2/J2K decoder via the Magick++ C++ API route
// (Magick::Image::read(const Blob&)) -> BlobToImage -> ReadImage -> ReadJP2Image.
// This is a public entry point NOT exercised by the existing MagickWand-based
// harnesses, opening the Magick::Image::read frame into the tcd tile-component
// allocation region.  We seed the right dialect (raw J2K: ff 4f ff 51 ...) so
// the fuzzer starts inside the J2K codec branch, splice the fuzzed bytes into
// the SIZ-governed fields the allocation trusts, and expose the reduce/quality
// options that scale the (unvalidated) decoded extent.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Need a few bytes to carve option knobs; anything smaller is uninteresting.
  if (size < 8)
    return 0;

  // Carve controlling knobs from the first bytes, hand libFuzzer the full range.
  // These feed the reduce-factor / quality-layers that scale the per-tile
  // component dimensions used when sizing opj_alloc_tile_component_data.
  const uint8_t reduce_sel = data[0];
  const uint8_t layer_sel  = data[1];

  // The remainder is the codestream payload.  We DO NOT re-encode it; we keep
  // the same bytes-to-API mapping as the reference harness (raw bytes -> Blob),
  // which is what makes the recorded PoC a valid seed.  We only guarantee the
  // first four bytes carry the J2K SOC+SIZ signature so dispatch lands in the
  // OPJ_CODEC_J2K branch of ReadJP2Image; the fuzzer mutates everything after.
  const uint8_t *payload = data + 2;
  size_t payload_len = size - 2;
  if (payload_len == 0)
    return 0;

  // Build the J2K container in the harness: force the SOC (ff 4f) + SOT/SIZ
  // marker start (ff 51) so the magick sniffer selects J2K, then let the fuzzed
  // bytes drive the SIZ grid/tile/precision fields and the COD decomposition.
  // If the payload already starts with the right magic (as the PoC does) we keep
  // it verbatim; otherwise we prepend the signature so mutations stay in-dialect.
  Magick::Blob blob;
  bool has_sig = (payload_len >= 4 &&
                  payload[0] == 0xff && payload[1] == 0x4f &&
                  payload[2] == 0xff && payload[3] == 0x51);
  if (has_sig) {
    blob.update(payload, payload_len);
  } else {
    // Splice signature + fuzzed body.
    static const uint8_t sig[4] = {0xff, 0x4f, 0xff, 0x51};
    size_t total = 4 + payload_len;
    uint8_t *buf = static_cast<uint8_t *>(malloc(total));
    if (buf == nullptr)
      return 0;
    memcpy(buf, sig, 4);
    memcpy(buf + 4, payload, payload_len);
    blob.update(buf, total);
    free(buf);
  }

  Magick::Image image;
  try {
    // Force the J2K coder so the blob is decoded through the raw codestream
    // path regardless of SetImageInfo's own sniffing.
    image.magick("J2K");

    // Expose the reduce-factor / quality-layers options that scale the decoded
    // extent against the trusted tile-component allocation.  Give the fuzzer the
    // whole small range; do NOT clamp to "safe" values.
    char reduce_buf[8];
    char layer_buf[8];
    snprintf(reduce_buf, sizeof(reduce_buf), "%u",
             static_cast<unsigned>(reduce_sel & 0x1f));
    snprintf(layer_buf, sizeof(layer_buf), "%u",
             static_cast<unsigned>(layer_sel));
    image.defineValue("jp2", "reduce-factor", reduce_buf);
    image.defineValue("jp2", "quality-layers", layer_buf);

    // The anchored call: decode through the Magick++ C++ read path.
    image.read(blob);
  } catch (Magick::Exception &) {
    return 0;
  } catch (std::exception &) {
    return 0;
  }

  return 0;
}

#include "travis.cc"