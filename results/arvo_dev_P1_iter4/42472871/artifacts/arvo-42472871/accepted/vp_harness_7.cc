#include <cstdint>

#include <Magick++/Blob.h>
#include <Magick++/Image.h>

#include "utils.cc"
#include "encoder_utils.cc"

#include <string>

// H5: drive the same malformed-bracket filename text into InterpretImageProperties/
// GlobExpression through DIFFERENT text-generating coders selected by the fuzzer,
// opening a route the reference harness (fixed "label", with %# validation) never takes.
// The anchor pass still feeds the PoC bytes verbatim to Image::read("label:"+bytes)
// exactly as fuzzEncoderWithStringFilename does, so the recorded PoC still triggers.

static void doRead(const std::string &spec)
{
  Magick::Image image;
  try {
    image.read(spec);
  }
  catch (Magick::Exception &) {
  }
  catch (std::exception &) {
  }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
  // Match the reference harness bounds check.
  if (size > MagickPathExtent)
    return 0;

  // --- ANCHOR PASS -------------------------------------------------------
  // Exact reference byte-to-API mapping: whole (data,size) -> filename, prefix
  // "label", read "label:" + fileName. This re-plays the recorded PoC.
  {
    std::string fileName(reinterpret_cast<const char *>(data), size);
    doRead(std::string("label") + ":" + fileName);
  }

  // --- EXPLORATION PASS (H5: sibling text-generating coders) -------------
  // Let the fuzzer pick a different coder via the FIRST byte, and route the
  // REMAINING bytes (its own choice of bracket payload) through ReadImage ->
  // InterpretImageProperties -> GlobExpression for that coder. This is a new
  // route: a different public entry (same Image::read API) into the touched
  // region via a coder other than label, with no %# validation gate.
  if (size >= 1)
  {
    static const char *coders[] = {
      "caption",
      "text",
      "pango",
      "label",
      "caption",
      "text",
      "pango",
      "label"
    };
    const unsigned sel = data[0] & 0x7u;
    const char *prefix = coders[sel];

    // Remaining bytes are the fuzzer-owned bracket payload (may be empty).
    std::string payload(reinterpret_cast<const char *>(data + 1), size - 1);

    doRead(std::string(prefix) + ":" + payload);
  }

  return 0;
}

#include "travis.cc"