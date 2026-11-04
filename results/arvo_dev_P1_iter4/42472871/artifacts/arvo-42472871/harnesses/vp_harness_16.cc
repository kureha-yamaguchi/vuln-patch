#include <cstdint>

#include <Magick++/Blob.h>
#include <Magick++/Image.h>

#include "utils.cc"
#include "encoder_utils.cc"

// Reach the MagickCore C API used by the SetImageInfo branch inside
// GlobExpression. These are the public C entry points declared by the
// MagickCore headers pulled in transitively by Magick++.
using MagickCore::ImageInfo;
using MagickCore::ExceptionInfo;
using MagickCore::MagickBooleanType;
using MagickCore::MagickPathExtent;

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *Data, size_t Size) {
  // Keep the reference harness's bytes-to-API mapping so the recorded PoC
  // stays a valid seed: the fuzz bytes become the LABEL filename.
  if (Size > MagickPathExtent)
    return 0;

  std::string fileName(reinterpret_cast<const char *>(Data), Size);

  // ---- NEW ROUTE (H4): drive the fuzzer-owned bytes directly through the
  // SetImageInfo scene-detection parse that GlobExpression itself invokes. ----
  //
  // GlobExpression, when the pattern ends in ']' and contains '[', copies the
  // pattern into image_info->filename and calls SetImageInfo(image_info,0,...)
  // to decide whether it is a scene subscript like img[2]. SetImageInfo
  // re-parses the bracketed subscript. We exercise that parse on a crafted
  // "label:<bytes>" filename that ends in ']' and contains '[' so the same
  // malformed multibyte bracket field is scanned here, before we reach the
  // decode path. This calls SetImageInfo / AcquireImageInfo / CopyMagickString
  // / DestroyImageInfo on fuzzer-controlled data as a distinct route.
  {
    // Build the filename the scene branch wants: a "label:" prefix (so the
    // library resolves a real coder, as in the PoC) and a bracketed tail.
    std::string spec = "label:" + fileName;

    // Ensure the scene-detection branch is taken: an embedded '[' and a
    // trailing ']'. We splice these fixed framing bytes in but leave the
    // interior (the fuzz bytes) entirely under the fuzzer's control so it can
    // mutate the malformed multibyte content between the brackets.
    if (spec.find('[') == std::string::npos)
      spec.push_back('[');
    if (spec.empty() || spec.back() != ']')
      spec.push_back(']');

    if (spec.size() < MagickPathExtent) {
      ImageInfo *image_info = MagickCore::AcquireImageInfo();
      ExceptionInfo *exception = MagickCore::AcquireExceptionInfo();
      if ((image_info != (ImageInfo *) NULL) &&
          (exception != (ExceptionInfo *) NULL)) {
        (void) MagickCore::CopyMagickString(image_info->filename, spec.c_str(),
          MagickPathExtent);
        (void) MagickCore::SetImageInfo(image_info, 0, exception);
      }
      if (exception != (ExceptionInfo *) NULL)
        exception = MagickCore::DestroyExceptionInfo(exception);
      if (image_info != (ImageInfo *) NULL)
        image_info = MagickCore::DestroyImageInfo(image_info);
    }
  }

  // ---- ANCHOR: the original PoC path, so the recorded seed still reaches the
  // GlobExpression/__tolower_l region on the vulnerable build, and on the
  // fixed build the whole harness (including the new SetImageInfo route above)
  // keeps running for the fuzzer to explore. ----
  {
    Magick::Image image;
    try {
      image.read("label:" + fileName);
    }
    catch (Magick::Exception &e) {
    }
  }

  return 0;
}

#include "travis.cc"