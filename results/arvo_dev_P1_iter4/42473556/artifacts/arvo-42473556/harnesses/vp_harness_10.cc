#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <Magick++/Blob.h>
#include <Magick++/Image.h>

#include "utils.cc"

// Pull in the MagickCore C API symbols we call directly (BlobToImage,
// SetImageInfo, etc.) so we can drive the blob through the generic blob
// entry point rather than Magick++'s Image::read wrapper.
using namespace MagickCore;

// Minimal valid J2K SIZ header splice: we build a raw codestream that starts
// with the SOC (ff 4f) + SIZ (ff 51) markers so SetImageInfo auto-detects J2K
// and BlobToImage dispatches to ReadJP2Image. The dimension/component fields
// inside the SIZ marker are carved from the fuzz bytes and left unclamped.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Initialise the library once.
  static bool initialized = false;
  if (!initialized) {
    Magick::InitializeMagick((const char *) NULL);
    initialized = true;
  }

  if (size < 4)
    return 0;

  // Build the J2K container in the harness: force the SOC marker (ff 4f) so
  // SetImageInfo detects the J2K dialect, then splice the fuzz bytes straight
  // after it. The fuzzer's mutations then shape the SIZ/COD/SOT fields that
  // control the trusted tile-component dimensions at the root cause.
  size_t total = size + 2;
  unsigned char *buffer = (unsigned char *) malloc(total);
  if (buffer == (unsigned char *) NULL)
    return 0;
  buffer[0] = 0xff;  // SOC marker high byte
  buffer[1] = 0x4f;  // SOC marker low byte
  memcpy(buffer + 2, data, size);

  // Route in through the public C API BlobToImage (H6) rather than the
  // Magick++ wrapper. This exercises SetImageInfo auto-detection + ReadImage
  // dispatch into ReadJP2Image with the same bytes-to-API mapping.
  ExceptionInfo *exception = AcquireExceptionInfo();
  ImageInfo *image_info = AcquireImageInfo();

  // Leave magick empty so SetImageInfo must detect J2K from the ff 4f magic,
  // exactly the branch the PoC relied on.
  *image_info->magick = '\0';

  Image *image = BlobToImage(image_info, buffer, total, exception);
  if (image != (Image *) NULL)
    image = DestroyImageList(image);

  image_info = DestroyImageInfo(image_info);
  exception = DestroyExceptionInfo(exception);

  free(buffer);
  return 0;
}

#include "travis.cc"