#include <cstdint>
#include <Magick++/Blob.h>
#include <Magick++/Image.h>
#include "utils.cc"
#include "encoder_utils.cc"
#include "travis.cc"

#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>

static bool validateFileName(const std::string &fileName)
{
  // Signature: this will most likely cause a timeout.
  if (fileName.find("%#") != std::string::npos)
    return false;
  return true;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *Data, size_t Size) {
  if (Size > MagickPathExtent)
    return 0;

  // Same bytes -> string mapping as the reference harness.
  std::string fileName(reinterpret_cast<const char*>(Data), Size);
  if (!validateFileName(fileName))
    return 0;

  // Route 1: the raw bytes as a glob pattern against the configure list
  // (GetConfigureInfoList -> GlobExpression(name, pattern)).
  {
    MagickCore::ExceptionInfo *exception = MagickCore::AcquireExceptionInfo();
    size_t number_options = 0;
    const MagickCore::ConfigureInfo **options =
      MagickCore::GetConfigureInfoList(fileName.c_str(), &number_options,
        exception);
    if (options != (const MagickCore::ConfigureInfo **) NULL)
      MagickCore::RelinquishMagickMemory((void *) options);
    exception = MagickCore::DestroyExceptionInfo(exception);
  }

  // Route 2: read the label through the MagickCore ReadImages entry point
  // (ReadImages -> ReadImage -> ReadLABELImage -> InterpretImageProperties
  //  -> GlobExpression).
  {
    std::string spec = std::string("label:") + fileName;
    MagickCore::ImageInfo *image_info = MagickCore::AcquireImageInfo();
    MagickCore::ExceptionInfo *exception = MagickCore::AcquireExceptionInfo();
    MagickCore::Image *images =
      MagickCore::ReadImages(image_info, spec.c_str(), exception);
    if (images != (MagickCore::Image *) NULL)
      images = MagickCore::DestroyImageList(images);
    exception = MagickCore::DestroyExceptionInfo(exception);
    image_info = MagickCore::DestroyImageInfo(image_info);
  }

  // Anchor: the Magick++ read path, same as the reference harness.
  Magick::Image image;
  try {
    image.read(std::string("label:") + fileName);
  }
  catch (Magick::Exception &e) {
  }
  return 0;
}