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

// Same denylist as the reference label harness: "%#" usually times out.
static bool validateLabelFileName(const std::string &fileName)
{
  if (fileName.find("%#") != std::string::npos)
    return false;
  return true;
}

// Route 1: use the fuzzed bytes directly as a glob *pattern* through the
// configure-list registry. GetConfigureInfoList -> GlobExpression(name,
// pattern, ...), so the pattern is attacker controlled. It ends in ']' and
// contains '[', which triggers the SetImageInfo scene check, and then the
// glob evaluation itself. That evaluation runs on invalid UTF-8 code points,
// the same root cause behind the crash at __tolower_l. Only names the
// project registers are matched against, so this is a different
// expression source than the label/property path.
static void probeConfigureGlob(const std::string &pattern)
{
  MagickCore::ExceptionInfo *exception = MagickCore::AcquireExceptionInfo();
  size_t number_options = 0;
  const MagickCore::ConfigureInfo **list =
    MagickCore::GetConfigureInfoList(pattern.c_str(), &number_options,
      exception);
  if (list != (const MagickCore::ConfigureInfo **) NULL)
    list = (const MagickCore::ConfigureInfo **)
      MagickCore::RelinquishMagickMemory((void *) list);
  exception = MagickCore::DestroyExceptionInfo(exception);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *Data, size_t Size)
{
  // Same size bound and byte mapping as fuzzEncoderWithStringFilename.
  if (Size > MagickPathExtent)
    return 0;

  std::string fileName(reinterpret_cast<const char *>(Data), Size);
  if (validateLabelFileName(fileName) == false)
    return 0;

  // New route first: on a fixed build this runs fully and keeps exploring
  // GlobExpression through the configure registry.
  probeConfigureGlob(fileName);

  // Anchor: the exact label:<bytes> read the PoC was shaped for
  // (ReadImage -> ReadLABELImage -> InterpretImageProperties ->
  //  GlobExpression).
  Magick::Image image;
  try {
    image.read(std::string("label:") + fileName);
  }
  catch (Magick::Exception &e) {
  }
  return 0;
}