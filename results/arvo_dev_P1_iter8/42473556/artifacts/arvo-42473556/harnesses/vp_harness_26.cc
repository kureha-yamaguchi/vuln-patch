#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <MagickCore/MagickCore.h>

// New route into ReadJP2Image / BlobToImage:
//   - use the MagickCore C API directly (not Magick++ / MagickWand)
//   - set image_info->extract (crop/extract region) and image_info->size so
//     that ReadJP2Image takes the opj_set_decode_area extract branch:
//       (image->columns != 0) && (image->rows != 0)  -> opj_set_decode_area
//   - force the JP2/J2K coder via image_info->magick so SetImageInfo's blob
//     magic detection is driven by the (fuzzer-owned) codestream header.

static void init_once()
{
  static bool done = false;
  if (!done) {
    MagickCoreGenesis(nullptr, MagickFalse);
    done = true;
  }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
  init_once();

  // Need a couple of bytes to carve the extract geometry fields.
  if (size < 8)
    return 0;

  // Carve the controlling fields explicitly from the fuzz input and give the
  // fuzzer the whole range (no clamping to "safe" values). These drive
  // image->columns/rows (extract width/height) and image->extract_info.x/y,
  // which ReadJP2Image feeds unchecked into opj_set_decode_area.
  uint16_t ex_w = (uint16_t)(data[0] | (data[1] << 8));
  uint16_t ex_h = (uint16_t)(data[2] | (data[3] << 8));
  uint16_t ex_x = (uint16_t)(data[4] | (data[5] << 8));
  uint16_t ex_y = (uint16_t)(data[6] | (data[7] << 8));

  // The remainder is the J2K codestream payload (PoC starts ff 4f ff 51 ...).
  const uint8_t *payload = data + 8;
  size_t payload_len = size - 8;
  if (payload_len == 0)
    return 0;

  ExceptionInfo *exception = AcquireExceptionInfo();
  if (exception == (ExceptionInfo *) NULL)
    return 0;

  ImageInfo *image_info = AcquireImageInfo();
  if (image_info == (ImageInfo *) NULL) {
    exception = DestroyExceptionInfo(exception);
    return 0;
  }

  // Force the J2K/JP2 coder regardless of what SetImageInfo would guess, so the
  // fuzzer-owned codestream header is what drives openjp2.
  (void) CopyMagickString(image_info->magick, "J2K", MagickPathExtent);
  (void) CopyMagickString(image_info->filename, "fuzz.j2k", MagickPathExtent);

  // Set the extract/crop region: this makes image->columns/rows non-zero inside
  // ReadJP2Image, selecting the opj_set_decode_area extract branch (H2) rather
  // than the plain opj_decode path the original PoC exercised.
  char geom[MagickPathExtent];
  (void) FormatLocaleString(geom, MagickPathExtent, "%ux%u+%u+%u",
    (unsigned) (ex_w == 0 ? 1 : ex_w), (unsigned) (ex_h == 0 ? 1 : ex_h),
    (unsigned) ex_x, (unsigned) ex_y);
  (void) CloneString(&image_info->extract, geom);

  // Also carve a "size" hint (the requested decode dimensions) from the same
  // fuzzer bytes; this influences cp_reduce/geometry derivation paths.
  char sizestr[MagickPathExtent];
  (void) FormatLocaleString(sizestr, MagickPathExtent, "%ux%u",
    (unsigned) ex_w, (unsigned) ex_h);
  (void) CloneString(&image_info->size, sizestr);

  Image *image = (Image *) NULL;
  try {
    // Direct MagickCore entry point (distinct from the Magick++ / MagickWand
    // routes used by other harnesses). BlobToImage -> ReadImage -> ReadJP2Image,
    // but now with the extract region populated.
    image = BlobToImage(image_info, payload, payload_len, exception);
  } catch (...) {
    if (image != (Image *) NULL)
      image = DestroyImageList(image);
    image_info = DestroyImageInfo(image_info);
    exception = DestroyExceptionInfo(exception);
    return 0;
  }

  if (image != (Image *) NULL) {
    // Oracle: when an extract region of W x H was requested and the decode
    // succeeded, the produced image must not exceed the requested extract
    // geometry. A correct extract/crop reader bounds the output to the
    // requested region; a larger result means the reader indexed component
    // data by a geometry inconsistent with the one it clipped to.
    size_t want_w = (size_t)(ex_w == 0 ? 1 : ex_w);
    size_t want_h = (size_t)(ex_h == 0 ? 1 : ex_h);
    if (image->columns > want_w || image->rows > want_h) {
      fprintf(stderr,
        "[oracle:jp2-extract-geometry] decoded %zux%zu exceeds requested "
        "extract %zux%zu\n",
        (size_t) image->columns, (size_t) image->rows, want_w, want_h);
      std::abort();
    }
    image = DestroyImageList(image);
  }

  image_info = DestroyImageInfo(image_info);
  exception = DestroyExceptionInfo(exception);
  return 0;
}