#include <cstdint>

#include <Magick++/Blob.h>
#include <Magick++/Image.h>

#include "utils.cc"
#include "encoder_utils.cc"

// Pull in the MagickCore C API we need for the SetImageInfo route (H4).
#include <MagickCore/MagickCore.h>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Allow a bit extra to make sure we do proper bounds checking in Magick++.
  if (size > MagickCore::MagickPathExtent)
    return 0;

  // One-time library initialisation.
  static bool initialized = false;
  if (!initialized) {
    Magick::InitializeMagick(nullptr);
    initialized = true;
  }

  // Carve the fuzzer-owned interior bytes.
  std::string fileName(reinterpret_cast<const char *>(data), size);

  // --- NEW ROUTE: drive the same malformed bracket field straight through
  // SetImageInfo (H4), the sibling parse inside GlobExpression's
  // scene-detection branch. We build the container ourselves so the
  // scene-detection branch is taken: force an embedded '[' and a trailing ']'.
  {
    MagickCore::ImageInfo *image_info = MagickCore::AcquireImageInfo();
    if (image_info != (MagickCore::ImageInfo *) NULL) {
      // Construct a filename that ends in ']' and contains '[' so SetImageInfo
      // re-parses the bracket subscript / scene list over the fuzz bytes.
      std::string probe = "label:[";
      probe += fileName;
      if (probe.empty() || probe.back() != ']')
        probe += ']';

      (void) MagickCore::CopyMagickString(image_info->filename, probe.c_str(),
        MagickCore::MagickPathExtent);

      MagickCore::ExceptionInfo *exception = MagickCore::AcquireExceptionInfo();
      if (exception != (MagickCore::ExceptionInfo *) NULL) {
        (void) MagickCore::SetImageInfo(image_info, 0, exception);
        exception = MagickCore::DestroyExceptionInfo(exception);
      }
      image_info = MagickCore::DestroyImageInfo(image_info);
    }
  }

  // --- ANCHOR: reproduce the PoC's bytes-to-API mapping. Keep the embedded
  // '[' and trailing ']' so the scene-detection branch fires in the full
  // label-decode path too.
  {
    std::string spec = fileName;
    if (spec.find('[') == std::string::npos)
      spec = "[" + spec;
    if (spec.empty() || spec.back() != ']')
      spec += ']';

    Magick::Image image;
    try {
      image.read("label:" + spec);
    } catch (Magick::Exception &) {
    }
  }

  return 0;
}

#include "travis.cc"