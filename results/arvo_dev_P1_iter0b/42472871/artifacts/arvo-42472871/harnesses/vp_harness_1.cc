#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>

#include <Magick++/Blob.h>
#include <Magick++/Image.h>

#include "utils.cc"
#include "encoder_utils.cc"

// Root cause: InterpretImageProperties() expands the LABEL filename as an
// embedded-format string.  When the expansion yields a pattern ending in ']'
// that contains '[', GlobExpression()/SetImageInfo() walk the (possibly
// malformed / non-ASCII multibyte, e.g. 0xf7 0x91 0x8e 0xa7) bytes past the
// terminator and feed an out-of-range code to __tolower_l, giving a SEGV.
//
// The reference label harness drives this through the generic encoder path.
// We keep its exact bytes-to-API mapping (raw bytes -> filename string, no
// re-encoding, no length prefix) so the recorded PoC remains a valid seed,
// then diverge: we also drive the SAME parsed filename through sibling
// LABEL-style coders whose readers call InterpretImageProperties on the same
// filename property, exercising additional call paths into the crash region.

static bool validateFileName(const std::string &fileName)
{
  // Signature: this will most likely cause a timeout.
  if (fileName.find("%#") != std::string::npos)
    return false;
  return true;
}

static void tryEncoder(const std::string &encoder, const std::string &fileName)
{
  try {
    Magick::Image image;
    image.read(encoder + ":" + fileName);
  }
  catch (Magick::Exception &) {
  }
  catch (std::exception &) {
  }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
  // Mirror the reference harness's bounds check so the PoC byte range is
  // interpreted identically.
  if (size > MagickPathExtent)
    return 0;

  // SAME bytes-to-API mapping as fuzzEncoderWithStringFilename: construct a
  // std::string straight from the raw fuzz bytes, no translation.
  std::string fileName(reinterpret_cast<const char *>(data), size);

  if (!validateFileName(fileName))
    return 0;

  // Anchor: the exact path the PoC was shaped for.
  tryEncoder("label", fileName);

  // Explore: sibling coders that interpret the filename as an embedded-format
  // string and route through InterpretImageProperties() -> GlobExpression(),
  // the same root-cause call chain, along paths the reference harness never
  // exercises.
  static const char *const siblingEncoders[] = {
    "caption",
    "text",
    "pango",
  };
  for (size_t i = 0; i < sizeof(siblingEncoders) / sizeof(siblingEncoders[0]); i++)
    tryEncoder(siblingEncoders[i], fileName);

  return 0;
}

#include "travis.cc"