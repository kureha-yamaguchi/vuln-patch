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
#include <vector>

static bool validateFileName(const std::string &fileName)
{
  // Signature: this will most likely cause a timeout.
  if (fileName.find("%#") != std::string::npos)
    return false;
  return true;
}

// Drive a glob pattern through the configure-list enumerator, which matches
// every configure entry name against the pattern with GlobExpression.
static void globThroughConfigureList(const std::string &pattern)
{
  if (pattern.empty())
    return;
  MagickCore::ExceptionInfo *exception = MagickCore::AcquireExceptionInfo();
  size_t number_options = 0;
  const MagickCore::ConfigureInfo **list =
    MagickCore::GetConfigureInfoList(pattern.c_str(), &number_options,
      exception);
  if (list != (const MagickCore::ConfigureInfo **) NULL)
    (void) MagickCore::RelinquishMagickMemory((void *) list);
  exception = MagickCore::DestroyExceptionInfo(exception);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *Data, size_t Size)
{
  if (Size > MagickPathExtent)
    return 0;

  std::string fileName(reinterpret_cast<const char *>(Data), Size);
  if (!validateFileName(fileName))
    return 0;

  // Strings are NUL-terminated in the C API; mirror what the label coder sees.
  std::string cstr(fileName.c_str());

  // New route: the same bytes used as glob patterns for a different
  // enumerator (GetConfigureInfoList -> GlobExpression).  First the whole
  // string, then each embedded %[...] property pattern, which is exactly the
  // pattern InterpretImageProperties hands to GlobExpression.
  globThroughConfigureList(cstr);
  size_t pos = 0;
  int budget = 8;
  while (budget-- > 0 && (pos = cstr.find("%[", pos)) != std::string::npos) {
    size_t start = pos + 2;
    size_t end = cstr.find(']', start);
    if (end == std::string::npos)
      break;
    std::string inner = cstr.substr(start, end - start);
    globThroughConfigureList(inner);
    // Also the bracketed form, which exercises the scene-detection branch.
    globThroughConfigureList(std::string("*") + inner + "[0]");
    pos = end + 1;
  }

  // Anchor: identical bytes-to-API mapping as the reference harness.
  Magick::Image image;
  try {
    image.read("label:" + fileName);
  }
  catch (Magick::Exception &e) {
  }
  return 0;
}