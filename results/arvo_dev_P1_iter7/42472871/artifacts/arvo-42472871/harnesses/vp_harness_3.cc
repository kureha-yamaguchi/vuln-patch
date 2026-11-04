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

// New route into GlobExpression: the configure registry glob lookup.
// The pattern string comes straight from the fuzzed bytes (and from the
// "%[...]" glob bodies embedded in them, which is what InterpretImageProperties
// would hand to GlobExpression on the label path).
static void probeConfigureGlob(const std::string &pattern)
{
  MagickCore::ExceptionInfo *exception = MagickCore::AcquireExceptionInfo();
  size_t number_options = 0;
  const MagickCore::ConfigureInfo **list =
    MagickCore::GetConfigureInfoList(pattern.c_str(), &number_options,
      exception);
  if (list != (const MagickCore::ConfigureInfo **) NULL)
    MagickCore::RelinquishMagickMemory((void *) list);
  exception = MagickCore::DestroyExceptionInfo(exception);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *Data, size_t Size)
{
  if (Size > MagickPathExtent)
    return 0;

  std::string fileName(reinterpret_cast<const char *>(Data), Size);
  if (!validateFileName(fileName))
    return 0;

  // c_str() view stops at the first NUL, matching what the C APIs will see.
  std::string cview(fileName.c_str());

  // 1) Raw input as a glob pattern against the configure registry.
  probeConfigureGlob(cview);

  // 2) Each "%[...]" body as a glob pattern (the same pattern the label
  //    coder's property interpolation would glob with).
  size_t pos = 0;
  int count = 0;
  while (count < 8 && (pos = cview.find("%[", pos)) != std::string::npos) {
    size_t start = pos + 2;
    size_t end = cview.find(']', start);
    if (end == std::string::npos)
      break;
    std::string body = cview.substr(start, end - start);
    probeConfigureGlob(body);
    pos = end + 1;
    count++;
  }

  // 3) Anchor: same bytes-to-API mapping as the reference harness.
  Magick::Image image;
  try {
    image.read("label:" + fileName);
  }
  catch (Magick::Exception &e) {
  }

  // 4) Re-entrant ping of the same spec (PingImage -> ReadImage -> label).
  try {
    Magick::Image pinged;
    pinged.ping("label:" + fileName);
  }
  catch (Magick::Exception &e) {
  }

  return 0;
}