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

// H4: drive the fuzzer-owned pattern into GlobExpression via the magick
// (format) splay-tree listing APIs: GetMagickInfoList and GetMagickList.
static void probeMagickListing(const std::string &pattern)
{
  MagickCore::ExceptionInfo *exception = MagickCore::AcquireExceptionInfo();

  size_t number_formats = 0;
  const MagickCore::MagickInfo **formats =
    MagickCore::GetMagickInfoList(pattern.c_str(), &number_formats, exception);
  if (formats != (const MagickCore::MagickInfo **) NULL)
    MagickCore::RelinquishMagickMemory((void *) formats);

  size_t number_names = 0;
  char **names = MagickCore::GetMagickList(pattern.c_str(), &number_names,
    exception);
  if (names != (char **) NULL)
    {
      for (size_t i = 0; i < number_names; i++)
        if (names[i] != (char *) NULL)
          names[i] = MagickCore::DestroyString(names[i]);
      MagickCore::RelinquishMagickMemory(names);
    }

  exception = MagickCore::DestroyExceptionInfo(exception);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *Data, size_t Size)
{
  if (Size > MagickPathExtent)
    return 0;

  // Same bytes-to-string mapping as the reference harness.
  std::string fileName(reinterpret_cast<const char *>(Data), Size);
  if (validateFileName(fileName) == false)
    return 0;

  // New route first: pattern goes straight into GlobExpression against
  // every registered magick name.
  probeMagickListing(fileName);

  // Anchored route: label coder -> InterpretImageProperties -> GlobExpression.
  return fuzzEncoderWithStringFilename("label", Data, Size, validateFileName);
}