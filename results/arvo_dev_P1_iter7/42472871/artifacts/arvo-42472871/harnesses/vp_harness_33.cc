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

// New route into GlobExpression: the configure-list lookup takes a glob
// pattern straight from the caller and matches it against every configure
// key (GetConfigureInfoList -> GlobExpression).  The same pattern bytes that
// reach GlobExpression through label:/InterpretImageProperties are fed here
// as the glob pattern, so any invalid-UTF-8 handling inside the bracket
// expression is exercised from a different caller.
static void probeConfigureGlob(const std::string &pattern)
{
  MagickCore::ExceptionInfo *exception = MagickCore::AcquireExceptionInfo();
  size_t number_options = 0;
  const MagickCore::ConfigureInfo **list =
    MagickCore::GetConfigureInfoList(pattern.c_str(), &number_options,
      exception);
  if (list != (const MagickCore::ConfigureInfo **) NULL)
    (void) MagickCore::RelinquishMagickMemory((void *) list);
  exception = MagickCore::DestroyExceptionInfo(exception);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *Data, size_t Size) {
  // Same limit as the reference harness.
  if (Size > MagickPathExtent)
    return 0;

  // Same bytes-to-string mapping as fuzzEncoderWithStringFilename.
  std::string fileName(reinterpret_cast<const char *>(Data), Size);
  if (validateFileName(fileName) == false)
    return 0;

  // Route 1 (new): the raw bytes as a glob pattern for configure lookup.
  probeConfigureGlob(fileName);

  // Route 1b: every %[...] embedded escape body as its own glob pattern,
  // mirroring how property expansion hands the inner text to the globber.
  size_t pos = 0;
  while ((pos = fileName.find("%[", pos)) != std::string::npos) {
    size_t end = fileName.find(']', pos + 2);
    if (end == std::string::npos)
      break;
    std::string inner = fileName.substr(pos + 2, end - (pos + 2));
    if (!inner.empty())
      probeConfigureGlob(inner);
    pos = end + 1;
  }

  // Anchor: the original label: route (Magick::Image::read -> ReadImage ->
  // ReadLABELImage -> InterpretImageProperties -> GlobExpression).
  Magick::Image image;
  try {
    image.read(std::string("label:") + fileName);
  }
  catch (Magick::Exception &e) {
  }
  return 0;
}