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

static bool validateFileName(const std::string &fileName)
{
  // Signature: this will most likely cause a timeout.
  if (fileName.find("%#") != std::string::npos)
    return false;

  return true;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *Data, size_t Size) {
  // Same bounds and filtering as the reference harness so the PoC stays valid.
  if (Size > MagickPathExtent)
    return 0;

  std::string fileName(reinterpret_cast<const char*>(Data), Size);
  if (validateFileName(fileName) == false)
    return 0;

  // Route 1: feed the same bytes as a glob pattern to the configure registry.
  // GetConfigureInfoList -> GlobExpression(name, pattern, ...), including the
  // "scene" branch (pattern ending in ']' with a '[') that runs SetImageInfo.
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

  // Route 2: ping the label coder (PingImage -> ReadImage -> ReadLABELImage ->
  // InterpretImageProperties -> GlobExpression) instead of a full read.
  {
    Magick::Image image;
    try {
      image.ping("label:" + fileName);
    }
    catch (Magick::Exception &) {
    }
    catch (std::exception &) {
    }
  }

  // Anchor: the reference bytes-to-API mapping (full read of "label:<bytes>").
  return fuzzEncoderWithStringFilename("label", Data, Size, validateFileName);
}

#include "travis.cc"