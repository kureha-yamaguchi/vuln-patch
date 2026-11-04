#include <cstdint>

#include <Magick++/Blob.h>
#include <Magick++/Image.h>

#include "utils.cc"
#include "encoder_utils.cc"

// MagickCore public API for the new route (declared in MagickCore via Image.h -> magick-type includes).
#include <MagickCore/MagickCore.h>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Keep the reference harness's bounds behaviour so the recorded PoC maps cleanly.
  if (size > MagickPathExtent)
    return 0;

  // Ensure the library is initialised exactly once (InitializeMagick is used by
  // the project's own fuzz scaffolding; call it defensively here as well).
  static bool initialised = false;
  if (!initialised) {
    MagickCoreGenesis("encoder_label_fuzzer", MagickFalse);
    initialised = true;
  }

  // Build a NUL-terminated string from the fuzz bytes (data is not guaranteed terminated).
  std::string payload(reinterpret_cast<const char*>(data), size);

  // Anchor dialect: make sure the property-expansion '%[' token leads the text so
  // the InterpretImageProperties expander path is taken, matching the PoC shape
  // ("%[#]%[*\xf7...\x5d"). The fuzzer owns the remainder.
  std::string embed = "%[" + payload;

  // ---- NEW ROUTE 1: call InterpretImageProperties directly via MagickCore ----
  // This drives the malformed-bracket glob pattern straight through the property
  // expander -> GlobExpression over-read, using an ImageInfo whose filename ALSO
  // carries the pattern (the SetImageInfo scene-detection '[' .. ']' branch path).
  {
    ExceptionInfo *exception = AcquireExceptionInfo();
    ImageInfo *image_info = AcquireImageInfo();

    // Seed the filename field with the bracket pattern too, so the SetImageInfo
    // scene-detection branch inside GlobExpression re-parses the same field.
    CopyMagickString(image_info->filename, embed.c_str(), MagickPathExtent);

    char *result = InterpretImageProperties(image_info, (Image *) NULL,
      embed.c_str(), exception);
    if (result != (char *) NULL)
      result = DestroyString(result);

    image_info = DestroyImageInfo(image_info);
    exception = DestroyExceptionInfo(exception);
  }

  // ---- NEW ROUTE 2: ReadImages (uncovered entry) rather than ReadImage ----
  // ReadImages -> ReadImage -> ReadLABELImage -> InterpretImageProperties,
  // a sibling public entry point into the same region. Spell the magick prefix
  // explicitly so the LABEL coder is selected and the bracket text flows in.
  {
    ExceptionInfo *exception = AcquireExceptionInfo();
    ImageInfo *image_info = AcquireImageInfo();

    std::string spec = "label:" + embed;
    CopyMagickString(image_info->filename, spec.c_str(), MagickPathExtent);

    Image *images = ReadImages(image_info, spec.c_str(), exception);
    if (images != (Image *) NULL)
      images = DestroyImageList(images);

    image_info = DestroyImageInfo(image_info);
    exception = DestroyExceptionInfo(exception);
  }

  // ---- ANCHOR: reproduce the PoC's own route last so, on the FIXED build, the
  // new routes above have already executed and the fuzzer can explore from them.
  // Same bytes-to-API mapping as the reference harness (label: + raw bytes). ----
  {
    Magick::Image image;
    try {
      image.read("label:" + payload);
    }
    catch (Magick::Exception &) {
    }
    catch (std::exception &) {
    }
  }

  return 0;
}

#include "travis.cc"