#include <cstdint>

#include <Magick++/Blob.h>
#include <Magick++/Image.h>

#include "utils.cc"
#include "encoder_utils.cc"

// H2: InterpretImageProperties via a DIFFERENT public entry point / encoder.
//
// The accepted set drives the "label" pseudo-coder (ReadLABELImage ->
// InterpretImageProperties -> GlobExpression -> __tolower_l). The LABEL coder
// is reached through fuzzEncoderWithStringFilename("label", ...). To open a new
// route into the SAME region (InterpretImageProperties forwarding attacker text
// into GlobExpression's unterminated-bracket scan), this harness drives the
// "caption" pseudo-coder instead. ReadCAPTIONImage interprets
// image_info->filename as embedded text the same way ReadLABELImage does, so
// the same '%[' ... ']' bracket/multibyte pattern reaches the unchecked
// bracket-class advance in GlobExpression along a path this set has not walked.
//
// We keep the reference harness's exact byte-to-API mapping for the PoC:
// the fuzz bytes become the std::string filename verbatim, spliced after the
// coder prefix "caption:", with no length prefix, no re-encoding, no consumed
// prefix bytes. That preserves the recorded PoC "%[#]%[*\xf7...\x5d" as a valid
// seed while routing it through a sibling coder entry point.

static bool validateFileName(const std::string &fileName)
{
  // Mirror the reference harness guard (avoid the "%#" timeout case) so we do
  // not change the byte-to-API mapping the PoC depends on.
  if (fileName.find("%#") != -1)
    return false;

  return true;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *Data, size_t Size) {
  // New public route: the "caption" pseudo-coder (ReadCAPTIONImage) rather than
  // the already-covered "label" coder. Same region, different entry path into
  // InterpretImageProperties -> GlobExpression.
  return fuzzEncoderWithStringFilename("caption", Data, Size, validateFileName);
}

#include "travis.cc"