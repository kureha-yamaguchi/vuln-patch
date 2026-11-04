#include <cstdint>
#include <Magick++/Blob.h>
#include <Magick++/Image.h>
#include "utils.cc"

// Reach ReadImage (and ReadJP2Image through GetImageDecoder) via the MagickCore
// public API directly, forcing magick='J2K' so dispatch goes to the JP2 coder
// along a different route than Magick++::Image::read / BlobToImage auto-detect.
#include <MagickCore/MagickCore.h>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Need at least a SOC marker's worth of bytes to be meaningful.
  if (size < 4)
    return 0;

  // One-time library init (Magick++ does this, but drive the MagickCore side
  // explicitly so this harness is self-sufficient on this route).
  static bool initialized = false;
  if (!initialized) {
    MagickCore::MagickCoreGenesis("crop_fuzzer", MagickCore::MagickFalse);
    initialized = true;
  }

  // The fuzzed bytes ARE the J2K codestream payload (same bytes-to-API mapping
  // as the reference harness: the whole blob, no length prefix, no re-encoding).
  const void *payload = static_cast<const void *>(data);
  const size_t payload_len = size;

  MagickCore::ExceptionInfo *exception = MagickCore::AcquireExceptionInfo();
  MagickCore::ImageInfo *image_info = MagickCore::AcquireImageInfo();

  // Force the coder selection to J2K and set up a native-blob filename so
  // ReadImage dispatches straight to ReadJP2Image without content auto-detect.
  (void) MagickCore::CopyMagickString(image_info->magick, "J2K",
    MagickPathExtent);
  (void) MagickCore::CopyMagickString(image_info->filename, "J2K:blob",
    MagickPathExtent);

  // Attach the fuzzed codestream as an in-memory blob so OpenBlob reads it.
  image_info->blob = const_cast<void *>(payload);
  image_info->length = payload_len;

  MagickCore::Image *image = MagickCore::ReadImage(image_info, exception);

  if (image != (MagickCore::Image *) NULL) {
    MagickCore::DetachBlob(image->blob);
    image = MagickCore::DestroyImageList(image);
  }

  // Do not let DestroyImageInfo free the fuzzer-owned blob.
  image_info->blob = (void *) NULL;
  image_info->length = 0;

  image_info = MagickCore::DestroyImageInfo(image_info);
  exception = MagickCore::DestroyExceptionInfo(exception);
  return 0;
}

#include "travis.cc"