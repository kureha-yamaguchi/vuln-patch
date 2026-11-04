#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <Magick++/Blob.h>
#include <Magick++/Image.h>

#include "utils.cc"
#include "encoder_utils.cc"

#include <MagickCore/MagickCore.h>

using namespace MagickCore;

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Keep PoC-compatible bytes->filename mapping, but drive a NEW route:
  // BlobToImage() -> ReadImage() -> ReadLABELImage() -> InterpretImageProperties()
  // -> GlobExpression() -> __tolower_l, reached through the C API on a blob,
  // never used by the existing Magick++ string-filename harnesses.
  if (size > (size_t) MagickPathExtent)
    return 0;

  // Build a NUL-terminated copy of the fuzzed bytes to use as the coder filename,
  // which is what InterpretImageProperties() expands via GlobExpression().
  char *fileName = (char *) malloc(size + 1);
  if (fileName == (char *) NULL)
    return 0;
  if (size > 0)
    memcpy(fileName, data, size);
  fileName[size] = '\0';

  ExceptionInfo *exception = AcquireExceptionInfo();
  ImageInfo *image_info = AcquireImageInfo();

  // Force the LABEL coder so the blob is decoded by ReadLABELImage, whose
  // image_info->filename is fed to InterpretImageProperties().
  (void) CopyMagickString(image_info->magick, "LABEL", MagickPathExtent);
  (void) CopyMagickString(image_info->filename, fileName, MagickPathExtent);

  // Route 1: BlobToImage — a public entry point no accepted harness calls.
  Image *image = BlobToImage(image_info, data, size, exception);
  if (image != (Image *) NULL)
    image = DestroyImageList(image);

  // Route 2: ReadImages — drive the same filename string through a second,
  // distinct public entry point that also reaches ReadImage/ReadLABELImage.
  {
    char spec[MagickPathExtent];
    (void) FormatLocaleString(spec, MagickPathExtent, "label:%s", fileName);
    ExceptionInfo *exception2 = AcquireExceptionInfo();
    ImageInfo *info2 = AcquireImageInfo();
    Image *images = ReadImages(info2, spec, exception2);
    if (images != (Image *) NULL)
      images = DestroyImageList(images);
    info2 = DestroyImageInfo(info2);
    exception2 = DestroyExceptionInfo(exception2);
  }

  image_info = DestroyImageInfo(image_info);
  exception = DestroyExceptionInfo(exception);
  free(fileName);
  return 0;
}

#include "travis.cc"