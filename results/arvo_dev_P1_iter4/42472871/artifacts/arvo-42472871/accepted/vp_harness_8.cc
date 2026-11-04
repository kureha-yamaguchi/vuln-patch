#include <cstdint>

#include <Magick++/Blob.h>
#include <Magick++/Image.h>

#include "utils.cc"
#include "encoder_utils.cc"

// H1: GlobExpression via a text-generating coder OTHER than label:.
//
// Root cause: GlobExpression's '[...]' range-matching path walks the pattern
// with GetUTFOctets after '-' / '\\' without re-checking for the NUL
// terminator, so a truncated / multibyte-mangled bracket expression lets the
// pattern pointer run past the end of the string and the subsequent
// LocaleToLowercase/__tolower_l dereferences out of bounds.
//
// The recorded PoC reached this via label:. The function GlobExpression is
// NOT specific to the label coder -- every coder that calls
// InterpretImageProperties on image_info->filename routes the same
// fuzzer-controlled text into GlobExpression (via the '%[' property-expansion
// branch). The "caption" coder is exactly such a text coder and goes through
// ReadCAPTIONImage -> InterpretImageProperties, a DIFFERENT entry path into
// the touched region than ReadLABELImage.
//
// We keep the reference harness's bytes->filename mapping intact (the fuzz
// bytes ARE the bracket pattern, no re-encoding, no length prefix), but drive
// them through the caption: coder instead of label:. The recorded PoC remains
// a valid seed because its whole payload is the filename text.

static void initOnce()
{
  static bool initialized = false;
  if (!initialized)
  {
    Magick::InitializeMagick(nullptr);
    initialized = true;
  }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *Data, size_t Size)
{
  initOnce();

  // Mirror fuzzEncoderWithStringFilename's bounds check so the PoC maps 1:1.
  if (Size > MagickPathExtent)
    return 0;

  // Same bytes->string construction as the reference harness: the fuzz bytes
  // are the raw filename (the bracket pattern), no translation.
  std::string fileName(reinterpret_cast<const char*>(Data), Size);

  // Route the same text through a DIFFERENT text coder's
  // InterpretImageProperties path: "caption:" instead of "label:".
  // caption's ReadCAPTIONImage calls InterpretImageProperties on
  // image_info->filename exactly like label, so a malformed bracket glob in
  // the filename reaches the same unchecked GlobExpression bracket walk by a
  // path no accepted harness has driven.
  {
    Magick::Image image;
    try {
      image.read("caption:" + fileName);
    }
    catch (Magick::Exception &) {
    }
    catch (std::exception &) {
    }
  }

  // Also drive the same pattern through "pango:" -- another text-generating
  // coder reaching InterpretImageProperties, a further distinct entry path.
  {
    Magick::Image image;
    try {
      image.read("pango:" + fileName);
    }
    catch (Magick::Exception &) {
    }
    catch (std::exception &) {
    }
  }

  return 0;
}