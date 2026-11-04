#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <Magick++/Blob.h>
#include <Magick++/Image.h>

// Pull in the C MagickWand public API (a route no accepted harness uses).
#include <MagickWand/MagickWand.h>

#include "utils.cc"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Need a few control bytes plus a codestream payload.
  if (size < 8) {
    return 0;
  }

  // Carve controlling fields from the first bytes. Give libFuzzer the whole
  // range for each -- do NOT clamp to "safe" values; the point of H3 is to let
  // extract/decode-area geometry disagree with the header-declared tile
  // allocation.
  uint16_t crop_w = (uint16_t)(data[0] | (data[1] << 8));
  uint16_t crop_h = (uint16_t)(data[2] | (data[3] << 8));
  int16_t  crop_x = (int16_t)(data[4] | (data[5] << 8));
  int16_t  crop_y = (int16_t)(data[6] | (data[7] << 8));

  const uint8_t *payload = data + 8;
  size_t payload_len = size - 8;
  if (payload_len == 0) {
    return 0;
  }

  // Ensure MagickWand environment is initialised. MagickWandGenesis is
  // idempotent enough to call repeatedly here (guarded by its own state).
  MagickCore::MagickWandGenesis();

  MagickCore::MagickWand *wand = MagickCore::NewMagickWand();
  if (wand == (MagickCore::MagickWand *) NULL) {
    MagickCore::MagickWandTerminus();
    return 0;
  }

  // Force JP2/J2K interpretation of the raw codestream and feed the H3
  // controlling options into the ImageInfo that ReadJP2Image reads back via
  // GetImageOption() and the extract/decode-area branch.
  //
  // MagickSetFormat seeds image_info->magick so BlobToImage dispatches to the
  // JP2 coder even for a bare J2K codestream (ff 4f ff 51 ...).
  (void) MagickCore::MagickSetFormat(wand, "J2K");

  // jp2:reduce-factor and jp2:quality-layers flow into parameters.cp_reduce /
  // cp_layer, altering resolution/layer geometry relative to the allocated
  // tile-component buffer -- part of the controlled-field set for this region.
  {
    char rf[16];
    (void) snprintf(rf, sizeof(rf), "%u", (unsigned)(data[0] & 0x1f));
    (void) MagickCore::MagickSetOption(wand, "jp2:reduce-factor", rf);
    char ql[16];
    (void) snprintf(ql, sizeof(ql), "%u", (unsigned)(data[1] & 0x0f));
    (void) MagickCore::MagickSetOption(wand, "jp2:quality-layers", ql);
  }

  // Build an extract/size geometry string so that, after read, image->columns
  // and image->rows are non-zero and image->extract_info carries the offset.
  // In ReadJP2Image this is exactly the branch that calls opj_set_decode_area
  // with header-declared tile geometry, i.e. sibling hypothesis H3.
  //
  // Format: WxH+X+Y (full unclamped fuzz range for all four fields).
  {
    char geom[64];
    (void) snprintf(geom, sizeof(geom), "%ux%u%+d%+d",
                    (unsigned)crop_w, (unsigned)crop_h,
                    (int)crop_x, (int)crop_y);
    // "size" seeds image_info->size (-> image->columns/rows after read);
    // "extract" seeds image_info->extract (-> image->extract_info).
    (void) MagickCore::MagickSetOption(wand, "size", geom);
    (void) MagickCore::MagickSetOption(wand, "extract", geom);
  }

  // Drive the same codestream bytes into the region through the MagickWand
  // public entry point MagickReadImageBlob -> BlobToImage -> ReadImage ->
  // ReadJP2Image, with the decode-area branch armed. This is a route no
  // accepted harness walks.
  MagickCore::MagickBooleanType ok =
    MagickCore::MagickReadImageBlob(wand, payload, payload_len);

  if (ok != MagickCore::MagickFalse) {
    // If the header actually decoded, exercise the pixel path too so a
    // mismatched geometry that only bites during export is still reached.
    (void) MagickCore::MagickResetIterator(wand);
    (void) MagickCore::MagickGetImageWidth(wand);
    (void) MagickCore::MagickGetImageHeight(wand);
  }

  wand = MagickCore::DestroyMagickWand(wand);
  MagickCore::MagickWandTerminus();
  return 0;
}

#include "travis.cc"