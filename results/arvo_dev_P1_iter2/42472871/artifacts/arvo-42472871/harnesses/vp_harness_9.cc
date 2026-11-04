#include <cstdint>

#include <Magick++/Blob.h>
#include <Magick++/Image.h>

#include "utils.cc"
#include "encoder_utils.cc"

// Reach the MagickCore public entry points directly to open the uncovered
// ReadImages -> ReadImage -> InterpretImageProperties -> GlobExpression route.
#include <MagickCore/MagickCore.h>

#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>

// Drive the same fuzzed bytes into the label coder through two distinct public
// routes that both land in InterpretImageProperties/GlobExpression:
//   1) Magick::Image::ping(spec)         -> ReadImage         (C++ entry)
//   2) MagickCore ReadImages(info, spec) -> ReadImage         (uncovered route)
// The reference harness used Magick++ read(); neither ping() nor ReadImages()
// is covered, so this opens a new path into the region while keeping the exact
// bytes->filename mapping that makes the recorded PoC a valid seed.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Same bounds discipline as fuzzEncoderWithStringFilename.
  if (size > MagickPathExtent)
    return 0;

  // Same bytes-to-string mapping as the reference harness: no length prefix,
  // no re-encoding, just the raw bytes used as the filename portion.
  std::string fileName(reinterpret_cast<const char *>(data), size);

  // Mirror the reference harness's filter so the PoC stays a valid seed.
  if (fileName.find("%#") != std::string::npos) {
    // Still exercise a deeper route below; just skip the Magick++ read that
    // the reference harness would have skipped as well. Fall through to the
    // MagickCore ReadImages path, which the reference harness never takes.
  } else {
    // Route 1: Magick++ ping() -> ReadImage -> InterpretImageProperties.
    // ping() is a distinct public entry point from read().
    try {
      Magick::Image image;
      image.ping(std::string("label:") + fileName);
    } catch (Magick::Exception &) {
    } catch (std::exception &) {
    }
  }

  // Route 2: MagickCore ReadImages(), an uncovered public entry point that
  // reaches ReadImage -> ReadLABELImage -> InterpretImageProperties ->
  // GlobExpression along a path the Magick++ wrapper does not take.
  {
    ImageInfo *image_info = AcquireImageInfo();
    if (image_info != (ImageInfo *) NULL) {
      ExceptionInfo *exception = AcquireExceptionInfo();
      if (exception != (ExceptionInfo *) NULL) {
        std::string spec = std::string("label:") + fileName;

        // ReadImages copies filename from its argument.
        Image *images = ReadImages(image_info, spec.c_str(), exception);
        if (images != (Image *) NULL)
          images = DestroyImageList(images);

        exception = DestroyExceptionInfo(exception);
      }
      image_info = DestroyImageInfo(image_info);
    }
  }

  return 0;
}

#include "travis.cc"