#include <cstdint>
#include <Magick++/Blob.h>
#include <Magick++/Image.h>
#include "utils.cc"
#include "encoder_utils.cc"
#include "travis.cc"

// H2 route: reach InterpretImageProperties / GlobExpression through a DIFFERENT
// public entry point than fuzzEncoderWithStringFilename / Magick::Image::read.
//
// Instead of driving the fuzz bytes through the "label:"/"caption:" filename,
// we feed them to BlobToImage / ReadImages — two public MagickCore entry points
// into ReadImage that no accepted harness calls. We make the magick be "LABEL"
// (via the image_info->magick / filename prefix) so ReadLABELImage still fires
// and interprets the attacker-controlled filename text as the glob pattern.
//
// The PoC bytes are kept 1:1 as the filename text after the "LABEL:" prefix,
// exactly as the reference harness splices them after "label:".

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
  static bool initialized = false;
  if (!initialized)
  {
    MagickCore::MagickCoreGenesis((char *) NULL, MagickCore::MagickFalse);
    initialized = true;
  }

  // Mirror the reference harness bounds check so the PoC maps the same way.
  if (size > MagickPathExtent)
    return 0;

  // Build the filename text from the fuzz bytes verbatim (same mapping as the
  // reference harness: the whole input becomes the string after the coder).
  std::string fileName(reinterpret_cast<const char *>(data), size);

  MagickCore::ExceptionInfo *exception = MagickCore::AcquireExceptionInfo();
  MagickCore::ImageInfo *image_info = MagickCore::AcquireImageInfo();

  // Force the LABEL coder so ReadLABELImage -> InterpretImageProperties runs on
  // the attacker-controlled filename, which flows into GlobExpression via the
  // scene-detection bracket parse.
  std::string spec = "LABEL:" + fileName;
  MagickCore::CopyMagickString(image_info->filename, spec.c_str(),
    MagickPathExtent);

  // ROUTE 1 (new public entry point): ReadImages. This is a distinct
  // MagickCore entry into ReadImage not called by any accepted harness.
  {
    MagickCore::Image *images = MagickCore::ReadImages(image_info,
      spec.c_str(), exception);
    if (images != (MagickCore::Image *) NULL)
      images = MagickCore::DestroyImageList(images);
    MagickCore::ClearMagickException(exception);
  }

  // ROUTE 2 (new public entry point): BlobToImage. We hand it the fuzz bytes
  // as the blob AND the LABEL magick, so SetImageInfo/ReadImage selects the
  // LABEL coder and InterpretImageProperties is invoked on the filename text.
  {
    MagickCore::CopyMagickString(image_info->magick, "LABEL", MagickPathExtent);
    MagickCore::CopyMagickString(image_info->filename, spec.c_str(),
      MagickPathExtent);
    MagickCore::Image *blobImage = MagickCore::BlobToImage(image_info,
      data, size, exception);
    if (blobImage != (MagickCore::Image *) NULL)
      blobImage = MagickCore::DestroyImageList(blobImage);
    MagickCore::ClearMagickException(exception);
  }

  image_info = MagickCore::DestroyImageInfo(image_info);
  exception = MagickCore::DestroyExceptionInfo(exception);
  return 0;
}