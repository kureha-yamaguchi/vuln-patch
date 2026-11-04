#include <cstdint>

#include <Magick++/Blob.h>
#include <Magick++/Image.h>

#include "utils.cc"

// H6: BlobToImage route into ReadJP2Image.
// Anchor on the reference harness bytes-to-API mapping (Magick::Blob built from
// the fuzz bytes, length unmodified), but drive the bytes through the C
// MagickCore BlobToImage public entry point directly, with magick forced to
// "J2K" so SetImageInfo / GetMagickInfo dispatch straight to the JP2 coder.
// This opens a route (BlobToImage + AcquireImageInfo/AcquireExceptionInfo +
// MagickCore::SetImageInfo via a forced magick string) distinct from the
// Magick++ generic read path, while still reaching the same ReadJP2Image
// allocate-then-read site that trusts codestream SIZ/COD tile dimensions.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size == 0)
    return 0;

  // Initialize the library once.
  static const bool initialized = []() {
    MagickCore::MagickCoreGenesis((const char *) NULL, MagickCore::MagickFalse);
    return true;
  }();
  (void) initialized;

  MagickCore::ExceptionInfo *exception = MagickCore::AcquireExceptionInfo();
  MagickCore::ImageInfo *image_info = MagickCore::AcquireImageInfo();

  // Force the J2K coder so we land in ReadJP2Image's IsJ2K / OPJ_CODEC_J2K
  // branch regardless of whether the fuzzer mutated the leading magic bytes.
  MagickCore::CopyMagickString(image_info->magick, "J2K",
                               MagickCore::MagickPathExtent);

  MagickCore::Image *image =
      MagickCore::BlobToImage(image_info, (const void *) data, size, exception);

  if (image != (MagickCore::Image *) NULL)
    MagickCore::DestroyImageList(image);

  // Also exercise the auto-detection path (magick empty -> SetImageInfo),
  // so the fuzzer can reach the JP2 container selection branch too.
  MagickCore::ImageInfo *auto_info = MagickCore::AcquireImageInfo();
  MagickCore::Image *auto_image =
      MagickCore::BlobToImage(auto_info, (const void *) data, size, exception);
  if (auto_image != (MagickCore::Image *) NULL)
    MagickCore::DestroyImageList(auto_image);
  auto_info = MagickCore::DestroyImageInfo(auto_info);

  image_info = MagickCore::DestroyImageInfo(image_info);
  exception = MagickCore::DestroyExceptionInfo(exception);

  return 0;
}

#include "travis.cc"