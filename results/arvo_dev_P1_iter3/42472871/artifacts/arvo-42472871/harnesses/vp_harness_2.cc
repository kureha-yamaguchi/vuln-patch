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

// Same denial rule as the reference harness: "%#" signatures time out.
static bool validateFileName(const std::string &fileName)
{
  if (fileName.find("%#") != std::string::npos)
    return false;
  return true;
}

// H3 route: ReadImages / BlobToImage -> ReadImage -> (LABEL coder)
// -> InterpretImageProperties -> GlobExpression, driven with the same
// "label:" + raw-bytes filename that the reference harness builds.
static void routeThroughReadImages(const std::string &spec)
{
  MagickCore::ExceptionInfo *exception = MagickCore::AcquireExceptionInfo();
  MagickCore::ImageInfo *info = MagickCore::AcquireImageInfo();
  if (info != (MagickCore::ImageInfo *) NULL)
    {
      MagickCore::Image *images =
        MagickCore::ReadImages(info, spec.c_str(), exception);
      if (images != (MagickCore::Image *) NULL)
        images = MagickCore::DestroyImageList(images);
      info = MagickCore::DestroyImageInfo(info);
    }
  exception = MagickCore::DestroyExceptionInfo(exception);
}

static void routeThroughBlobToImage(const std::string &spec,
  const uint8_t *Data, size_t Size)
{
  if (Size == 0)
    return;
  MagickCore::ExceptionInfo *exception = MagickCore::AcquireExceptionInfo();
  MagickCore::ImageInfo *info = MagickCore::AcquireImageInfo();
  if (info != (MagickCore::ImageInfo *) NULL)
    {
      (void) MagickCore::CopyMagickString(info->magick, "LABEL",
        MagickPathExtent);
      (void) MagickCore::CopyMagickString(info->filename, spec.c_str(),
        MagickPathExtent);
      MagickCore::Image *images =
        MagickCore::BlobToImage(info, Data, Size, exception);
      if (images != (MagickCore::Image *) NULL)
        images = MagickCore::DestroyImageList(images);
      info = MagickCore::DestroyImageInfo(info);
    }
  exception = MagickCore::DestroyExceptionInfo(exception);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *Data, size_t Size)
{
  if (Size > MagickPathExtent)
    return 0;

  // Same bytes-to-API mapping as the reference harness.
  std::string fileName(reinterpret_cast<const char *>(Data), Size);
  if (!validateFileName(fileName))
    return 0;
  const std::string spec = std::string("label") + ":" + fileName;

  // New routes first: C API entry points into ReadImage.
  routeThroughReadImages(spec);
  routeThroughBlobToImage(spec, Data, Size);

  // Anchor: the Magick++ string-filename path.
  Magick::Image image;
  try {
    image.read(spec);
  }
  catch (Magick::Exception &e) {
  }
  return 0;
}

#include "travis.cc"