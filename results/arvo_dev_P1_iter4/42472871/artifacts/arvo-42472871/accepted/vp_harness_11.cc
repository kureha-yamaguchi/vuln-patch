#include <cstdint>
#include <Magick++/Blob.h>
#include <Magick++/Image.h>
#include "utils.cc"
#include "encoder_utils.cc"

#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>

// MagickCore public C API — reachable through the Magick++ headers above.
using MagickCore::ImageInfo;
using MagickCore::Image;
using MagickCore::ExceptionInfo;

extern "C" {
  ImageInfo *AcquireImageInfo(void);
  ImageInfo *DestroyImageInfo(ImageInfo *);
  ExceptionInfo *AcquireExceptionInfo(void);
  ExceptionInfo *DestroyExceptionInfo(ExceptionInfo *);
  size_t CopyMagickString(char *, const char *, const size_t);
  Image *ReadImages(ImageInfo *, const char *, ExceptionInfo *);
  Image *DestroyImageList(Image *);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Keep the reference harness's bounds discipline.
  if (size > MagickPathExtent)
    return 0;

  // Initialise the library once (same spirit as the reference harness).
  static bool initialized = false;
  if (!initialized) {
    Magick::InitializeMagick(nullptr);
    initialized = true;
  }

  // Carve the fuzz payload exactly like the reference mapping: the raw bytes
  // become the string after the coder prefix. No re-encoding, no length prefix.
  std::string fileName(reinterpret_cast<const char *>(data), size);

  // NEW ROUTE: instead of Magick::Image::read() -> ReadImage, drive the same
  // bytes through the uncovered public entry point ReadImages(), which takes a
  // filename *pattern*. ReadImages parses the pattern itself and ultimately
  // invokes ReadImage -> InterpretImageProperties -> GlobExpression on the
  // label: coder. This is a different call sequence into the same region: the
  // bracket/glob walk is reached through the multi-image list reader, whose own
  // pattern handling the fix never touched.
  std::string spec = "label:" + fileName;

  ImageInfo *image_info = AcquireImageInfo();
  if (image_info == (ImageInfo *) NULL)
    return 0;
  (void) CopyMagickString(image_info->filename, spec.c_str(), MagickPathExtent);

  ExceptionInfo *exception = AcquireExceptionInfo();
  if (exception == (ExceptionInfo *) NULL) {
    image_info = DestroyImageInfo(image_info);
    return 0;
  }

  // Real work on the new route before (and during) the anchored parse.
  Image *images = ReadImages(image_info, spec.c_str(), exception);
  if (images != (Image *) NULL)
    images = DestroyImageList(images);

  exception = DestroyExceptionInfo(exception);
  image_info = DestroyImageInfo(image_info);
  return 0;
}

#include "travis.cc"