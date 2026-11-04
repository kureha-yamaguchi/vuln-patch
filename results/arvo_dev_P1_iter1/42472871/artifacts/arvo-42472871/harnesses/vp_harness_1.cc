#include <cstdint>

#include <Magick++/Blob.h>
#include <Magick++/Image.h>

#include "utils.cc"
#include "encoder_utils.cc"

// Root cause: GlobExpression() (MagickCore/token.c) is invoked by
// InterpretImageProperties() via SetImageInfo() on the pattern-shaped
// image_info->filename.  The crash occurs in __tolower_l, reached from
// GlobExpression when it walks a '['...']' bracket pattern whose body ends
// with a multi-byte / malformed UTF sequence, advancing the pattern pointer
// (GetUTFOctets) past the terminating ']' and off the end of the string.
// The PoC "%[#]%[*....]" drives this through the "label" coder, whose
// ReadLABELImage passes image_info->filename to InterpretImageProperties.
//
// Siblings: the SAME GlobExpression over-read is reachable through any coder
// whose reader feeds image_info->filename (or a derived property string) into
// InterpretImageProperties.  Many coders do this on the filename text.  So we
// keep the exact PoC bytes-to-API mapping of the reference harness (fileName
// constructed verbatim from (Data,Size), encoder prefix "encoder:fileName")
// but we rotate across several coders that funnel the same bracket/pattern
// filename text through the same InterpretImageProperties -> GlobExpression
// path, and we also re-enter the read repeatedly so re-entrant parsing of the
// same malformed pattern is exercised.

// Mirror of the reference harness entry: anchor on the "label" coder so the
// recorded PoC is a valid seed, then explore sibling coders.
static bool validateFileName(const std::string &fileName)
{
  // Keep the reference guard so the PoC maps identically.
  if (fileName.find("%#") != -1)
    return false;
  return true;
}

static void tryCoder(const std::string &encoder, const std::string &fileName)
{
  Magick::Image image;
  try {
    image.read(encoder + ":" + fileName);
  }
  catch (Magick::Exception &) {
  }
  catch (std::exception &) {
  }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *Data, size_t Size) {
  // Preserve the reference harness bounds check and byte mapping so the
  // recorded PoC remains a valid seed (no length prefix, no re-encoding).
  if (Size > MagickPathExtent)
    return 0;

  std::string fileName(reinterpret_cast<const char*>(Data), Size);

  if (validateFileName(fileName) == false)
    return 0;

  // Anchor: the exact path the PoC was shaped for.
  tryCoder("label", fileName);

  // Explore: other coders whose readers also push filename/property text
  // through InterpretImageProperties -> GlobExpression.  These are additional
  // call paths into the SAME root-cause function with the SAME malformed
  // bracket/pattern filename, probing whether the bug generalises beyond
  // the "label" coder.
  static const char *siblingCoders[] = {
    "caption",
    "text",
    "pango",
    "ttf",
    "xc"
  };
  for (const char *c : siblingCoders)
    tryCoder(c, fileName);

  // Re-entrant use: parse the same malformed pattern twice to catch state
  // that only misbehaves on repeated GlobExpression walks.
  tryCoder("label", fileName);

  return 0;
}

#include "travis.cc"