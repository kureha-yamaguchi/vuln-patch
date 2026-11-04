#include <cstdint>

#include <Magick++/Blob.h>
#include <Magick++/Image.h>

#include "utils.cc"
#include "encoder_utils.cc"

// Root cause: GlobExpression() (MagickCore/token.c) is invoked by SetImageInfo()
// on an attacker-controlled "filename" that ends with ']' and contains '['.
// It walks the pattern with GetUTFOctets()/GetUTFCode() and dereferences bytes
// past the valid portion of the (possibly truncated / multibyte-spanning) UTF-8
// string, then feeds a raw code point to __tolower_l. The crash is reached via
// label:<string> -> ReadLABELImage -> InterpretImageProperties -> GlobExpression.
//
// The reference target only drove the "label" coder. This harness anchors on the
// same bytes-to-filename mapping (so the recorded PoC stays valid) but EXPLORES
// sibling routes into the same GlobExpression()/InterpretImageProperties() region:
//   - via the "label:" coder (the original crash path), and
//   - via other coders whose readers also InterpretImageProperties() on the
//     attacker filename, and via the generic magick-prefix path where
//     SetImageInfo()/GlobExpression() parse the same filename string directly.
//
// By varying which encoder prefix is used we let the fuzzer's mutations of the
// PoC exercise GlobExpression() through several distinct call paths rather than
// just the single one the reference harness used.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
  // Keep the same bounds check the reference harness uses so the PoC maps
  // identically: oversized inputs are ignored by Magick++'s own fuzz utils.
  if (size > MagickPathExtent)
    return 0;

  // Anchor: the recorded PoC is the filename fed to the "label" coder exactly as
  // the reference harness did (same string construction, no re-encoding).
  // fuzzEncoderWithStringFilename builds std::string(Data, Size) internally.
  (void) fuzzEncoderWithStringFilename("label", data, size, NULL);

  // Explore: drive the SAME filename bytes through other coder readers that also
  // run InterpretImageProperties() on the filename, reaching GlobExpression()
  // via a different reader frame. These share the root cause (the glob walk over
  // the attacker filename) but take distinct entry paths into the region.
  static const char *encoders[] = {
    "caption",   // ReadCAPTIONImage -> InterpretImageProperties
    "label",     // same as anchor, kept for mutation coverage
    "pango",     // text coder that interprets the filename
    "xc",        // solid-color coder; name parsing path
  };

  for (size_t i = 0; i < sizeof(encoders) / sizeof(encoders[0]); i++)
  {
    std::string fileName(reinterpret_cast<const char *>(data), size);
    Magick::Image image;
    try {
      image.read(std::string(encoders[i]) + ":" + fileName);
    }
    catch (Magick::Exception &) {
    }
    catch (std::exception &) {
    }
  }

  // Explore: feed the raw bytes as a bare image spec (no coder prefix). This
  // exercises SetImageInfo()/GlobExpression() on the filename directly through
  // the generic ReadImage() magick-detection path, a sibling route into the
  // same glob-walk code without an intervening reader.
  {
    std::string rawSpec(reinterpret_cast<const char *>(data), size);
    Magick::Image image;
    try {
      image.read(rawSpec);
    }
    catch (Magick::Exception &) {
    }
    catch (std::exception &) {
    }
  }

  return 0;
}

#include "travis.cc"