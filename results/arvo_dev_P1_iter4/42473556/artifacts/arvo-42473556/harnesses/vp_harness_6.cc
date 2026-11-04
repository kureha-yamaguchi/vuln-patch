#include <cstdint>
#include <Magick++/Blob.h>
#include <Magick++/Image.h>
#include "utils.cc"

// Route H5: reach ReadJP2Image through the MagickCore C API ReadImage()
// (via BlobToImage) with ImageInfo->magick forced to "J2K", rather than
// through the Magick++ generic read() path that the reference harness uses.
// This drives the same undersized-tile-component over-read along a
// different public dispatch entry (GetImageDecoder -> ReadJP2Image).

#include <MagickCore/MagickCore.h>

#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size < 2)
    return 0;

  // Initialise the library once.
  static bool initialised = false;
  if (!initialised) {
    MagickCoreGenesis((char *) NULL, MagickFalse);
    initialised = true;
  }

  // Carve two controlling bytes that influence the extract/area path and
  // let the rest be the raw J2K codestream payload (same bytes-to-blob
  // mapping as the reference harness: no re-encoding, no length prefix).
  const uint8_t ctl0 = data[0];
  const uint8_t ctl1 = data[1];
  const uint8_t *payload = data + 2;
  size_t payload_len = size - 2;
  if (payload_len == 0)
    return 0;

  ExceptionInfo *exception = AcquireExceptionInfo();
  ImageInfo *image_info = AcquireImageInfo();

  // Force the J2K decoder selection explicitly: this makes ReadImage ->
  // BlobToImage dispatch to ReadJP2Image via GetImageDecoder with the
  // magick already resolved to "J2K", exercising the dispatch entry rather
  // than content auto-detection.
  (void) CopyMagickString(image_info->magick, "J2K", MagickPathExtent);
  (void) FormatLocaleString(image_info->filename, MagickPathExtent, "J2K:");

  // Drive the region-extraction branch in ReadJP2Image (opj_set_decode_area
  // path) for part of the input space: when number_scenes/scene are set,
  // the opj_get_decoded_tile single-tile path is taken instead, giving the
  // fuzzer a second sub-route into opj_tcd_decode_tile. Give libFuzzer the
  // whole range of these fields instead of clamping them.
  if ((ctl0 & 0x01) != 0) {
    image_info->number_scenes = (size_t) ctl0;
    image_info->scene = (size_t) ctl1;
  }

  // BlobToImage sets blob_info->blob/length then calls ReadImage, which is
  // the targeted uncovered dispatcher frame.
  Image *image = BlobToImage(image_info, payload, payload_len, exception);

  if (image != (Image *) NULL)
    image = DestroyImageList(image);

  image_info = DestroyImageInfo(image_info);
  exception = DestroyExceptionInfo(exception);
  return 0;
}

#include "travis.cc"