#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <Magick++/Blob.h>
#include <Magick++/Image.h>
#include "utils.cc"

// MagickCore C API — reached through the public MagickCore headers that
// Magick++ already pulls in. We drive BlobToImage directly with an
// ImageInfo whose "extract" option is set, forcing ReadJP2Image down the
// opj_set_decode_area() crop/extract branch (H2) instead of the plain
// opj_decode() branch the recorded PoC takes.
#include <MagickCore/MagickCore.h>

using namespace MagickCore;

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Need at least the extract geometry fields + some payload.
  if (size < 8)
    return 0;

  // One-time library init (Magick++ genesis handles MagickCore genesis too).
  static const bool initialized = []() {
    Magick::InitializeMagick(nullptr);
    return true;
  }();
  (void)initialized;

  // Carve the controlling extract geometry from the leading fuzz bytes.
  // Give libFuzzer the whole range: do NOT clamp to the codestream's real
  // dimensions. A mismatch between the requested decode area and the
  // codestream's tile/component geometry is precisely what stresses the
  // unchecked pixel-copy bounds in ReadJP2Image.
  uint16_t w  = (uint16_t)(data[0] | (data[1] << 8));
  uint16_t h  = (uint16_t)(data[2] | (data[3] << 8));
  int16_t  ox = (int16_t)(data[4] | (data[5] << 8));
  int16_t  oy = (int16_t)(data[6] | (data[7] << 8));

  const uint8_t *payload = data + 8;
  size_t payload_len = size - 8;
  if (payload_len == 0)
    return 0;

  // Keep the J2K dialect anchored: if the fuzzer has not already produced
  // a J2K SOC marker, splice one in so we start inside the right branch.
  // We build the blob buffer ourselves so the fuzzer owns SIZ/tile markers.
  unsigned char *buf = (unsigned char *)malloc(payload_len + 4);
  if (buf == nullptr)
    return 0;
  size_t blob_len;
  if (payload_len >= 4 && payload[0] == 0xff && payload[1] == 0x4f &&
      payload[2] == 0xff && payload[3] == 0x51) {
    memcpy(buf, payload, payload_len);
    blob_len = payload_len;
  } else {
    // Prepend the J2K SOC + start of SIZ so SetImageInfo/IsJ2K route to the
    // JP2/J2K reader; the fuzzer still controls the rest of the stream.
    buf[0] = 0xff; buf[1] = 0x4f; buf[2] = 0xff; buf[3] = 0x51;
    memcpy(buf + 4, payload, payload_len);
    blob_len = payload_len + 4;
  }

  ExceptionInfo *exception = AcquireExceptionInfo();
  ImageInfo *image_info = AcquireImageInfo();
  if (exception == nullptr || image_info == nullptr) {
    if (exception) DestroyExceptionInfo(exception);
    if (image_info) DestroyImageInfo(image_info);
    free(buf);
    return 0;
  }

  // Force the J2K coder.
  (void)CopyMagickString(image_info->magick, "J2K", MagickPathExtent);
  (void)CopyMagickString(image_info->filename, "fuzz.j2k", MagickPathExtent);

  // Set the extract geometry string. SetImageInfo / AcquireImage will parse
  // this into image->columns, image->rows and image->extract_info, which is
  // exactly the (columns!=0 && rows!=0) condition that drives ReadJP2Image
  // into opj_set_decode_area() — the H2 crop/extract route.
  char geom[64];
  snprintf(geom, sizeof(geom), "%ux%u%+d%+d",
           (unsigned)w, (unsigned)h, (int)ox, (int)oy);
  CloneString(&image_info->extract, geom);

  Image *image = (Image *) NULL;
  try {
    image = BlobToImage(image_info, buf, blob_len, exception);
  } catch (...) {
    if (image != (Image *) NULL)
      image = DestroyImageList(image);
    DestroyImageInfo(image_info);
    DestroyExceptionInfo(exception);
    free(buf);
    return 0;
  }

  if (image != (Image *) NULL)
    image = DestroyImageList(image);
  DestroyImageInfo(image_info);
  DestroyExceptionInfo(exception);
  free(buf);
  return 0;
}

#include "travis.cc"