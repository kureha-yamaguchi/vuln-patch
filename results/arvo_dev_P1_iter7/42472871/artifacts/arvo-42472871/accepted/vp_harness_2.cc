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

// Route 1: the fuzzed bytes used directly as a glob pattern against the
// configure / coder / color registries. Each of these walks a list and calls
// GlobExpression(name, pattern, ...) for every entry. That is the same
// matcher that crashed, reached without going through
// InterpretImageProperties.
static void probeGlobLists(const char *pattern)
{
  MagickCore::ExceptionInfo *exception = MagickCore::AcquireExceptionInfo();
  size_t n = 0;

  const MagickCore::ConfigureInfo **configure =
    MagickCore::GetConfigureInfoList(pattern, &n, exception);
  if (configure != (const MagickCore::ConfigureInfo **) NULL)
    MagickCore::RelinquishMagickMemory((void *) configure);

  n = 0;
  const MagickCore::CoderInfo **coders =
    MagickCore::GetCoderInfoList(pattern, &n, exception);
  if (coders != (const MagickCore::CoderInfo **) NULL)
    MagickCore::RelinquishMagickMemory((void *) coders);

  n = 0;
  const MagickCore::ColorInfo **colors =
    MagickCore::GetColorInfoList(pattern, &n, exception);
  if (colors != (const MagickCore::ColorInfo **) NULL)
    MagickCore::RelinquishMagickMemory((void *) colors);

  exception = MagickCore::DestroyExceptionInfo(exception);
}

// Route 2: the MagickCore ReadImages entry point. It performs its own
// filename/scene interpretation before dispatching to ReadImage, and from
// there into the LABEL coder.
static void probeReadImages(const std::string &spec)
{
  MagickCore::ExceptionInfo *exception = MagickCore::AcquireExceptionInfo();
  MagickCore::ImageInfo *info = MagickCore::AcquireImageInfo();
  MagickCore::Image *images = MagickCore::ReadImages(info, spec.c_str(),
    exception);
  if (images != (MagickCore::Image *) NULL)
    images = MagickCore::DestroyImageList(images);
  info = MagickCore::DestroyImageInfo(info);
  exception = MagickCore::DestroyExceptionInfo(exception);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *Data, size_t Size)
{
  if (Size > MagickPathExtent)
    return 0;

  // Same byte-to-string mapping as the reference harness.
  std::string fileName(reinterpret_cast<const char *>(Data), Size);
  if (validateFileName(fileName) == false)
    return 0;

  // New routes first: raw pattern into the registry glob walkers.
  probeGlobLists(fileName.c_str());

  // Then through ReadImages using the label: coder.
  const std::string spec = std::string("label:") + fileName;
  probeReadImages(spec);

  // Anchor: identical to the reference harness (Magick++ Image::read).
  Magick::Image image;
  try {
    image.read(spec);
  }
  catch (Magick::Exception &e) {
  }
  return 0;
}