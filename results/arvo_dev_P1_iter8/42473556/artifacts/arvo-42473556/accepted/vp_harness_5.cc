#include <cstdint>
#include <Magick++/Blob.h>
#include <Magick++/Image.h>
#include "utils.cc"
#include "travis.cc"

#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>

// Route under test (H5-family, new entry): reach ReadJP2Image through
// MagickCore::ReadInlineImage (data: URI -> Base64Decode -> BlobToImage ->
// ReadImage -> ReadJP2Image), and through BlobToImage with an ImageInfo that
// forces the J2K reader into its single-tile (opj_get_decoded_tile) and
// extract-area (opj_set_decode_area) modes. The raw fuzz bytes are the
// codestream in every route; mode parameters are taken from trailing bytes so
// the PoC prefix (J2K SOC/SIZ) stays intact.

static uint16_t rd16(const uint8_t *p) {
  return (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8));
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size < 12)
    return 0;

  // Mode parameters from the tail (do not disturb the codestream header).
  const uint8_t *tail = data + size - 10;
  const uint8_t mode = tail[0];
  const uint16_t scene = rd16(tail + 1);
  const uint16_t ew = rd16(tail + 3);
  const uint16_t eh = rd16(tail + 5);
  const uint8_t ex = tail[7];
  const uint8_t ey = tail[8];

  // ---- Route 1: ReadInlineImage with a data: URI carrying the raw bytes ----
  {
    size_t enc_len = 0;
    char *enc = MagickCore::Base64Encode(
        reinterpret_cast<const unsigned char *>(data), size, &enc_len);
    if (enc != (char *) NULL) {
      std::string content("data:image/jp2;base64,");
      content.append(enc, enc_len);
      enc = (char *) MagickCore::RelinquishMagickMemory(enc);
      MagickCore::ImageInfo *info =
          MagickCore::AcquireImageInfo();
      MagickCore::ExceptionInfo *exc = MagickCore::AcquireExceptionInfo();
      if (info != NULL && exc != NULL) {
        MagickCore::Image *img =
            MagickCore::ReadInlineImage(info, content.c_str(), exc);
        if (img != NULL)
          MagickCore::DestroyImageList(img);
      }
      if (exc != NULL)
        MagickCore::DestroyExceptionInfo(exc);
      if (info != NULL)
        MagickCore::DestroyImageInfo(info);
    }
  }

  // ---- Route 2: BlobToImage with forced J2K + tile / extract modes ----
  {
    MagickCore::ImageInfo *info = MagickCore::AcquireImageInfo();
    MagickCore::ExceptionInfo *exc = MagickCore::AcquireExceptionInfo();
    if (info != NULL && exc != NULL) {
      MagickCore::CopyMagickString(info->magick, (mode & 0x04) ? "JP2" : "J2K",
                                   MagickPathExtent);
      if (mode & 0x01) {
        // Single-tile decode branch: opj_get_decoded_tile(scene-1).
        info->number_scenes = 1;
        info->scene = (size_t) scene + 1;
      }
      if (mode & 0x02) {
        // Extract-area branch: opj_set_decode_area with fuzzer geometry.
        char geom[96];
        snprintf(geom, sizeof(geom), "%ux%u+%u+%u", (unsigned) ew + 1,
                 (unsigned) eh + 1, (unsigned) ex, (unsigned) ey);
        MagickCore::CloneString(&info->extract, geom);
      }
      MagickCore::Image *img =
          MagickCore::BlobToImage(info, data, size, exc);
      if (img != NULL)
        MagickCore::DestroyImageList(img);
    }
    if (exc != NULL)
      MagickCore::DestroyExceptionInfo(exc);
    if (info != NULL)
      MagickCore::DestroyImageInfo(info);
  }

  return 0;
}