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

  // Same bytes-to-API mapping as the reference harness: raw bytes form the
  // filename that follows the "label:" coder prefix.
  std::string fileName(reinterpret_cast<const char *>(Data), Size);
  if (!validateFileName(fileName))
    return 0;

  // Route 1: drive the same bytes as a glob pattern through the configure
  // registry lookup (GetConfigureInfoList -> GlobExpression). This is a
  // different public entry point into GlobExpression than the label coder.
  {
    MagickCore::ExceptionInfo *exception = MagickCore::AcquireExceptionInfo();
    size_t number_options = 0;
    const MagickCore::ConfigureInfo **list =
      MagickCore::GetConfigureInfoList(fileName.c_str(), &number_options,
        exception);
    if (list != (const MagickCore::ConfigureInfo **) NULL)
      MagickCore::RelinquishMagickMemory((void *) list);
    exception = MagickCore::DestroyExceptionInfo(exception);
  }

  // Route 2: ping the label image (PingImage -> ReadImage -> ReadLABELImage
  // -> InterpretImageProperties -> GlobExpression), a different reader mode
  // than a full read.
  {
    Magick::Image image;
    try {
      image.ping("label:" + fileName);
    }
    catch (Magick::Exception &e) {
    }
  }

  // Route 3: the original full read path, on a fresh image object.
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