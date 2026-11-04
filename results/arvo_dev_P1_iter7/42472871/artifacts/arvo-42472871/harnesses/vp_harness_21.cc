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

// New route into GlobExpression: the configure-info registry lookup. The raw
// fuzz bytes are used directly as the glob pattern, so invalid / out-of-range
// UTF-8 sequences reach the glob matcher via a non-label entry point.
static void probeConfigureInfoList(const std::string &pattern)
{
  MagickCore::ExceptionInfo *exception = MagickCore::AcquireExceptionInfo();
  size_t number_options = 0;
  const MagickCore::ConfigureInfo **list =
    MagickCore::GetConfigureInfoList(pattern.c_str(), &number_options,
      exception);
  if (list != (const MagickCore::ConfigureInfo **) NULL)
    MagickCore::RelinquishMagickMemory((void *) list);

  // Same pattern behind a leading '*' to exercise the recursive '*' branch.
  std::string starred = "*" + pattern;
  number_options = 0;
  list = MagickCore::GetConfigureInfoList(starred.c_str(), &number_options,
    exception);
  if (list != (const MagickCore::ConfigureInfo **) NULL)
    MagickCore::RelinquishMagickMemory((void *) list);
  exception = MagickCore::DestroyExceptionInfo(exception);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *Data, size_t Size) {
  if (Size > MagickPathExtent)
    return 0;

  std::string fileName(reinterpret_cast<const char*>(Data), Size);
  if (!validateFileName(fileName))
    return 0;

  // Strip at first NUL so the C-string APIs see the same bytes the
  // Magick++ read path effectively sees.
  std::string cpattern(fileName.c_str());
  if (!cpattern.empty())
    probeConfigureInfoList(cpattern);

  // Anchored route: identical bytes-to-API mapping as the reference harness.
  Magick::Image image;
  try {
    image.read("label:" + fileName);
  }
  catch (Magick::Exception &e) {
  }
  return 0;
}