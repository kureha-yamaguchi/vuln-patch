#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <Magick++/Blob.h>
#include <Magick++/Image.h>

#include "utils.cc"

// Reach ReadImage directly (H5): construct an ImageInfo with magick fixed to
// "J2K" and a blob attached, then call MagickCore::ReadImage, which dispatches
// via GetImageDecoder into ReadJP2Image. This opens a route distinct from
// BlobToImage / Magick::Image::read used by other harnesses.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Initialise the library once.
  static bool initialized = []() {
    MagickCore::MagickCoreGenesis("crop_fuzzer", MagickCore::MagickFalse);
    return true;
  }();
  (void) initialized;

  if (size == 0)
    return 0;

  // The whole input is the J2K codestream payload (same bytes-to-API mapping
  // as the PoC: raw codestream, no length prefix, no re-encoding). The SIZ/COD
  // dimension fields the root cause trusts live inside these bytes and are left
  // fully under fuzzer control.
  const unsigned char *payload = data;
  size_t payload_len = size;

  MagickCore::ExceptionInfo *exception = MagickCore::AcquireExceptionInfo();
  MagickCore::ImageInfo *image_info = MagickCore::AcquireImageInfo();
  if ((exception == (MagickCore::ExceptionInfo *) NULL) ||
      (image_info == (MagickCore::ImageInfo *) NULL)) {
    if (image_info != (MagickCore::ImageInfo *) NULL)
      image_info = MagickCore::DestroyImageInfo(image_info);
    if (exception != (MagickCore::ExceptionInfo *) NULL)
      exception = MagickCore::DestroyExceptionInfo(exception);
    return 0;
  }

  // Force the J2K coder branch and attach the blob so ReadImage's native-blob
  // path (GetMagickBlobSupport) hands the bytes straight to ReadJP2Image.
  (void) MagickCore::CopyMagickString(image_info->magick, "J2K",
                                      MagickPathExtent);
  (void) MagickCore::FormatLocaleString(image_info->filename, MagickPathExtent,
                                        "J2K:");
  image_info->blob = (void *) payload;
  image_info->length = payload_len;

  MagickCore::Image *image = MagickCore::ReadImage(image_info, exception);
  if (image != (MagickCore::Image *) NULL)
    image = MagickCore::DestroyImageList(image);

  // The library does not own our fuzzer-owned buffer; clear before destroy.
  image_info->blob = (void *) NULL;
  image_info->length = 0;
  image_info = MagickCore::DestroyImageInfo(image_info);
  exception = MagickCore::DestroyExceptionInfo(exception);
  return 0;
}

#include "travis.cc"