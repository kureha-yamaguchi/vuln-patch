#include <cstdint>

#include <Magick++/Blob.h>
#include <Magick++/Image.h>

#include "utils.cc"
#include "encoder_utils.cc"

// H2: InterpretImageProperties — caption/text pseudo-coder variant.
//
// The LABEL coder (original PoC) forwards image_info->filename straight into
// InterpretImageProperties(), which — when the string ends in ']' and contains
// '[' — passes it to GlobExpression() where the bracket-class scan walks past
// the NUL terminator on a truncated/multibyte bracket group, reaching
// __tolower_l on an out-of-bounds byte.
//
// The "caption:" pseudo-coder reads its text from image_info->filename exactly
// the same way (ReadCAPTIONImage -> InterpretImageProperties on the filename),
// so it exercises the identical unchecked glob parse via a different coder.
// We keep the reference harness's bytes->filename mapping (raw string, no
// re-encoding) so the recorded PoC remains a valid seed, but we splice it into
// the "caption:" dialect instead of "label:" so the fuzzer starts inside the
// sibling path.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Same bounds discipline as fuzzEncoderWithStringFilename: keep the string
  // small so Magick++ does its own path-length checks and we stay fast.
  if (size > MagickPathExtent)
    return 0;

  // Keep the PoC's bytes->API mapping intact: the fuzz bytes become the
  // NUL-safe property/filename text verbatim (embedded NULs are preserved by
  // std::string construction from (ptr,len), matching the reference harness).
  const std::string fileName(reinterpret_cast<const char *>(data), size);

  // Build the variant container in the harness: the fixed "caption:" magic
  // prefix selects the caption pseudo-coder whose reader interprets the
  // filename text through InterpretImageProperties -> GlobExpression. The
  // fuzzer owns everything after the colon, including '[' ']' and the
  // multibyte/invalid UTF-8 octets that drive the bracket-scan overrun.
  try {
    Magick::Image image;
    image.read("caption:" + fileName);
  }
  catch (Magick::Exception &) {
  }
  catch (std::exception &) {
  }

  // Explore a second sibling dialect from the same fuzzed state: "text:" is
  // another filename-as-text pseudo-coder path reaching the same
  // InterpretImageProperties -> GlobExpression call with the attacker string.
  try {
    Magick::Image image;
    image.read("text:" + fileName);
  }
  catch (Magick::Exception &) {
  }
  catch (std::exception &) {
  }

  return 0;
}

#include "travis.cc"