#include <cstdint>

#include <Magick++/Blob.h>
#include <Magick++/Image.h>

#include "utils.cc"

// Drive the JP2/J2K decode path through the MagickCore public BlobToImage
// entry (H6) rather than Magick::Image::read, so the crash stack enters
// BlobToImage -> ReadImage -> ReadJP2Image via a route not taken by the
// reference harness. We build a raw J2K container (ff 4f ff 51 ...) and let
// the fuzzer vary the SIZ dimension fields that control the under-sized tile
// buffer allocation.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  static const bool initialized = []() {
    MagickCore::MagickCoreGenesis((char *) NULL, MagickCore::MagickFalse);
    return true;
  }();
  (void) initialized;

  if (size < 4)
    return 0;

  // Build a raw J2K codestream in the harness: fixed SOC magic (ff 4f) +
  // SIZ marker (ff 51), then splice the fuzz bytes into the SIZ body and
  // beyond. This starts the library inside the J2K dialect so IsJ2K() in
  // ReadJP2Image selects OPJ_CODEC_J2K, and gives libFuzzer direct control
  // over the trusted dimension fields.
  const uint8_t header[] = { 0xff, 0x4f, 0xff, 0x51 };

  size_t total = sizeof(header) + size;
  uint8_t *buffer = (uint8_t *) malloc(total);
  if (buffer == NULL)
    return 0;
  memcpy(buffer, header, sizeof(header));
  memcpy(buffer + sizeof(header), data, size);

  MagickCore::ExceptionInfo *exception = MagickCore::AcquireExceptionInfo();
  MagickCore::ImageInfo *image_info = MagickCore::AcquireImageInfo();

  // Leave magick empty so SetImageInfo autodetects J2K from the magic bytes.
  image_info->magick[0] = '\0';

  MagickCore::Image *image =
    MagickCore::BlobToImage(image_info, buffer, total, exception);

  if (image != (MagickCore::Image *) NULL)
    image = MagickCore::DestroyImageList(image);

  image_info = MagickCore::DestroyImageInfo(image_info);
  exception = MagickCore::DestroyExceptionInfo(exception);
  free(buffer);

  return 0;
}

#include "travis.cc"