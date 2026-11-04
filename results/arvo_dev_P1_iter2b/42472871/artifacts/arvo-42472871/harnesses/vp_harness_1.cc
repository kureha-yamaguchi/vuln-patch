#include <cstdint>

#include <Magick++/Blob.h>
#include <Magick++/Image.h>

#include "utils.cc"
#include "encoder_utils.cc"

// Root cause: GlobExpression() (MagickCore/token.c) is reached via
// InterpretImageProperties() when the LABEL coder expands its filename as an
// embedded-format string. The pattern handed to GlobExpression() walks over
// UTF octets without validating that each GetUTFOctets() advance stays inside
// the string; a multibyte/high-byte sequence ending in ']' with a '[' present
// drives the "scene" detection branch and, deeper, feeds bytes to
// LocaleLowercase/__tolower_l past the end of the buffer. The crash was found
// through the "label:" coder via Magick::Image::read().
//
// This harness keeps the reference harness's bytes->filename mapping exactly
// (so the recorded PoC remains a valid seed), but EXPLORES around the anchor:
//   - it drops the validateFileName() gate so '%#' sequences (which route into
//     the property interpreter and glob matcher) are no longer filtered out;
//   - it re-drives the SAME fuzzed filename through additional property-bearing
//     coders ("caption", "label", "pango") that also pass their filename into
//     InterpretImageProperties(), opening sibling paths into the same region.
//
// We only use the public Magick++ API (Image::read), as the reference does.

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

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *Data, size_t Size) {
  // Same bounds guard the reference harness uses.
  if (Size > MagickPathExtent)
    return 0;

  // Same bytes->filename construction as fuzzEncoderWithStringFilename:
  // raw bytes, no length prefix, no re-encoding. This keeps the PoC valid.
  std::string fileName(reinterpret_cast<const char*>(Data), Size);

  // Anchor: the exact path the PoC was shaped for, but WITHOUT the
  // validateFileName() filter so '%#'-style patterns reach GlobExpression().
  tryRead("label:" + fileName);

  // Explore: sibling coders whose readers also interpret the filename as an
  // embedded property/format string, reaching InterpretImageProperties() ->
  // GlobExpression() along different call paths than ReadLABELImage.
  tryRead("caption:" + fileName);
  tryRead("pango:" + fileName);

  return 0;
}

#include "travis.cc"