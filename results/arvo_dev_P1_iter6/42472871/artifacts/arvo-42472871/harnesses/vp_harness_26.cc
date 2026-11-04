#include <cstdint>
#include <Magick++/Blob.h>
#include <Magick++/Image.h>
#include "utils.cc"
#include "encoder_utils.cc"
#include "travis.cc"

// H2: InterpretImageProperties variant.
//
// New route into the region: instead of driving Magick::Image::read() through
// the "label:" pseudo-coder (the PoC's own path, already covered), this harness
// drives the SAME attacker-controlled property text through
// Magick::Image::annotate() / artifact / format-string interpretation by using
// the public Magick++ API that forwards a user string into
// InterpretImageProperties -> GlobExpression via SetImageInfo scene detection.
//
// Concretely we:
//   1) build a real in-memory image (so InterpretImageProperties has an Image),
//   2) stuff the fuzz bytes (which own the '[' ']' + multibyte bracket group)
//      into image->filename via Magick::Image::fileName() and into an image
//      artifact/option, and
//   3) call Magick::Image::format()-style property interpretation through the
//      public attribute() accessor and annotate(), which internally call
//      InterpretImageProperties on the user-supplied string.
//
// This reaches InterpretImageProperties -> GlobExpression through
// Magick::Image::annotate / attribute, a public entry point NOT exercised by
// the existing "label:" fuzzEncoderWithStringFilename route, while still letting
// the recorded PoC's bracket-overrun pattern reach the unchecked bracket scan.

static bool initialized = false;

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
  // Keep the PoC's bytes-to-string mapping: the fuzz bytes become the property
  // text verbatim, no length prefix, no re-encoding.
  if (size > MagickPathExtent)
    return 0;

  // Build a NUL-terminated copy of the fuzz bytes as the attacker-controlled
  // property/filename string; this is what eventually feeds GlobExpression.
  std::string payload(reinterpret_cast<const char *>(data), size);

  try {
    Magick::Image image;

    // Give the image a small real geometry so annotate() has pixels to work on
    // and so the property-interpretation path (which runs during annotate and
    // during attribute/format expansion) is actually taken.
    image.size(Magick::Geometry(8, 8));
    image.read("xc:white");

    // Route 1: set the fuzz string as the filename of the image itself. Several
    // property interpretation paths run SetImageInfo scene-detection over the
    // filename, which calls GlobExpression with the bracket class scanner. This
    // is a different public entry point than Image::read("label:"+...).
    image.fileName(payload);

    // Route 2: drive the same string through the public artifact/attribute
    // mechanism and then request a format-interpreted attribute. The Magick++
    // attribute() getter and annotate() with a format string invoke
    // InterpretImageProperties on user-controlled text, reaching GlobExpression
    // via the scene-detection branch when the text contains '[' ... ']'.
    image.artifact("label", payload);

    // The format-expansion of a label artifact goes through
    // InterpretImageProperties; annotate with the fuzz text as the drawn text
    // triggers property interpretation of embedded "%[...]" expressions.
    image.annotate(payload, Magick::NorthWestGravity);

    // Also exercise the attribute getter which can trigger interpreted
    // property lookup.
    (void) image.attribute("label");
  }
  catch (Magick::Exception &) {
  }
  catch (std::exception &) {
  }

  return 0;
}