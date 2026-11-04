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

// New route into GlobExpression: the configure-list lookup uses the
// caller-supplied string as the glob *pattern*. This drives the same
// pattern bytes (scene-suffix "[...]" check + bracket-class matching
// over invalid/overlong UTF-8 code points) through a different public
// entry point than the label reader.
static void probeConfigureGlob(const std::string &pattern)
{
  MagickCore::ExceptionInfo *exception = MagickCore::AcquireExceptionInfo();
  size_t number_options = 0;
  const MagickCore::ConfigureInfo **options =
    MagickCore::GetConfigureInfoList(pattern.c_str(), &number_options,
      exception);
  if (options != (const MagickCore::ConfigureInfo **) NULL)
    MagickCore::RelinquishMagickMemory((void *) options);

  // Same pattern through the scene-geometry parser that GlobExpression's
  // SetImageInfo() relies on for "img[N]" style suffixes.
  (void) MagickCore::IsSceneGeometry(pattern.c_str(), MagickCore::MagickFalse);
  (void) MagickCore::IsSceneGeometry(pattern.c_str(), MagickCore::MagickTrue);

  exception = MagickCore::DestroyExceptionInfo(exception);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *Data, size_t Size)
{
  if (Size > MagickPathExtent)
    return 0;

  std::string fileName(reinterpret_cast<const char *>(Data), Size);
  if (validateFileName(fileName) == false)
    return 0;

  // 1) New route first: same bytes as a glob pattern via the configure list.
  probeConfigureGlob(fileName);

  // 2) Anchor: identical bytes-to-API mapping as the reference harness.
  return fuzzEncoderWithStringFilename("label", Data, Size, validateFileName);
}