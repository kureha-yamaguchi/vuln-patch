#include <cstdint>

#include <Magick++/Blob.h>
#include <Magick++/Image.h>

#include "utils.cc"
#include "encoder_utils.cc"

// H5: reach ReadImage -> InterpretImageProperties -> GlobExpression -> __tolower_l
// through various text-generating coders, not just label:.
// The root cause is the unchecked bracket walk in GlobExpression on a malformed
// multibyte '[...]' pattern taken from image_info->filename. Any coder that routes
// its filename through InterpretImageProperties reaches the same over-read.

static const char *kTextCoders[] = {
  "label",
  "caption",
  "text",
  "pango",
  "label",   // weight label so the PoC seed keeps hitting the anchor path
  "label",
  "caption",
  "text"
};

static void tryRead(const std::string &spec)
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
  // Allow a bit extra to make sure we do proper bounds checking in Magick++
  if (size > MagickPathExtent)
    return 0;

  // --- Anchor: preserve the reference harness's exact byte->API mapping.
  // The recorded PoC must reach GlobExpression via label: exactly as before:
  // whole (data,size) becomes the filename, prefixed by "label:".
  {
    std::string fileName(reinterpret_cast<const char*>(data), size);
    if (fileName.find("%#") == std::string::npos)
      tryRead(std::string("label") + ":" + fileName);
  }

  // --- Explore: let the fuzzer select a different text-generating coder and
  // splice the remaining bytes as the bracket payload. This drives the same
  // malformed-bracket filename text through a DIFFERENT coder's
  // InterpretImageProperties call (the H5 sibling route).
  if (size >= 1)
  {
    uint8_t sel = data[0];
    const char *coder =
      kTextCoders[sel % (sizeof(kTextCoders) / sizeof(kTextCoders[0]))];

    const uint8_t *payload = data + 1;
    size_t payload_size = size - 1;

    std::string fileName(reinterpret_cast<const char*>(payload), payload_size);

    // Mirror the reference harness's denylist to avoid pathological timeouts,
    // but do NOT clamp the bracket/multibyte bytes that control the bug.
    if (fileName.find("%#") == std::string::npos)
      tryRead(std::string(coder) + ":" + fileName);
  }

  return 0;
}

#include "travis.cc"