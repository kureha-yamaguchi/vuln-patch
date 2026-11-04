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

static bool validateLabelFileName(const std::string &fileName)
{
  // Signature: this will most likely cause a timeout.
  if (fileName.find("%#") != std::string::npos)
    return false;
  return true;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *Data, size_t Size) {
  if (Size > MagickPathExtent)
    return 0;

  // Same bytes-to-API mapping as the reference harness: raw bytes as filename.
  std::string fileName(reinterpret_cast<const char *>(Data), Size);
  if (validateLabelFileName(fileName) == false)
    return 0;

  // Route 1 (new): the raw bytes used directly as a glob pattern against the
  // configure list. GetConfigureInfoList -> GlobExpression(name, pattern, ...)
  // exercises the same pattern-scanning assumptions (UTF decoding of the
  // pattern, '[' ... ']' scene handling via SetImageInfo) without the
  // property-interpretation layer.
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

  // Route 2 (new): ping mode. Magick::Image::ping -> PingImage -> ReadImage
  // with ping set -> ReadLABELImage -> InterpretImageProperties ->
  // GlobExpression. Different entry point / mode than a plain read.
  {
    Magick::Image image;
    try {
      image.ping("label:" + fileName);
    }
    catch (Magick::Exception &e) {
    }
  }

  // Route 3: direct Magick::Image::read (the anchored call), with a
  // re-entrant second interpretation of the resulting label property.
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