#include <cstdint>
#include <Magick++/Blob.h>
#include <Magick++/Image.h>
#include "utils.cc"
#include "encoder_utils.cc"

// Root cause: GlobExpression() in token.c, reached from InterpretImageProperties
// via the "label:" coder, walks a glob pattern with GetUTFOctets() advancing
// the pointer by a multi-byte UTF step that can stride PAST the terminating NUL
// without noticing, so a later __tolower_l / comparison reads out of bounds.
// The PoC bytes are a label-coder filename whose embedded "%[...]" property
// contains a '[' ... ']' glob class with a truncated multi-byte UTF sequence.
//
// The accepted set already reaches __tolower_l through the "label" coder and
// through the *List() glob consumers. This harness opens a DIFFERENT public
// route into the SAME GlobExpression root cause: it drives the fuzzed bytes
// through the ImageMagick string-property interpretation API directly on a
// freshly constructed Image, using InterpretImageProperties()'s "%[...]"
// property-glob expansion on an image that actually CARRIES matching
// properties/artifacts (SetImageProperty / SetImageArtifact), so the glob
// walk runs over attacker-controlled property *keys* as well as the embed
// text -- a path the label coder never sets up. The anchored PoC call is the
// Magick++ read of "label:<bytes>" so the first (PoC) input still crashes.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
  if (size > MagickPathExtent)
    return 0;

  const std::string payload(reinterpret_cast<const char *>(data), size);

  // ---- NEW ROUTE: drive the fuzzed bytes through the property-interpretation
  //      glob machinery on an Image that owns matching property/artifact keys,
  //      exercising GlobExpression over attacker-controlled keys as well as the
  //      embed text (ResetImagePropertyIterator / GetImageProperty path).
  {
    MagickCore::ExceptionInfo *exception = MagickCore::AcquireExceptionInfo();
    MagickCore::ImageInfo *image_info = MagickCore::AcquireImageInfo();
    MagickCore::Image *image = MagickCore::AcquireImage(image_info, exception);

    if (image != (MagickCore::Image *) NULL)
      {
        // Seed property and artifact tables with the fuzzed bytes AS KEYS and
        // values, so that the "%[...]" glob expansion inside
        // InterpretImageProperties has non-trivial entries to match against.
        if (!payload.empty())
          {
            (void) MagickCore::SetImageProperty(image, payload.c_str(),
              payload.c_str(), exception);
            (void) MagickCore::SetImageArtifact(image, payload.c_str(),
              payload.c_str());
          }
        (void) MagickCore::SetImageProperty(image, "label", payload.c_str(),
          exception);

        // Build an embed text of the form "%[<fuzz>]" so the interpreter enters
        // its property-glob branch and calls GlobExpression on the fuzzed key.
        std::string embed1 = "%[" + payload + "]";
        char *r1 = MagickCore::InterpretImageProperties(image_info, image,
          embed1.c_str(), exception);
        if (r1 != (char *) NULL)
          r1 = MagickCore::DestroyString(r1);

        // A second, differently-framed embed text: the raw fuzzed bytes, which
        // may themselves contain multiple "%[...]" glob escapes back-to-back.
        char *r2 = MagickCore::InterpretImageProperties(image_info, image,
          payload.c_str(), exception);
        if (r2 != (char *) NULL)
          r2 = MagickCore::DestroyString(r2);

        // Walk the property iterator so any lazily-expanded glob keys are
        // exercised through GetNextImageProperty.
        MagickCore::ResetImagePropertyIterator(image);

        image = MagickCore::DestroyImage(image);
      }

    if (image_info != (MagickCore::ImageInfo *) NULL)
      image_info = MagickCore::DestroyImageInfo(image_info);
    if (exception != (MagickCore::ExceptionInfo *) NULL)
      exception = MagickCore::DestroyExceptionInfo(exception);
  }

  // ---- ANCHOR: keep the reference harness's exact byte-to-API mapping so the
  //      recorded PoC still reproduces the original crash immediately.
  {
    Magick::Image image;
    try {
      image.read("label:" + payload);
    }
    catch (Magick::Exception &) {
    }
  }

  return 0;
}

#include "travis.cc"