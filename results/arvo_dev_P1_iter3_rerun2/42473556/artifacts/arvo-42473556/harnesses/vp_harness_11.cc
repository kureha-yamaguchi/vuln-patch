#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

// Keep this block VERBATIM and FIRST.
#include <Magick++/Blob.h>
#include <Magick++/Image.h>
#include "utils.cc"

// MagickWand public C API — a route into BlobToImage/ReadImage/ReadJP2Image
// that no accepted harness uses. We call it through its fully-qualified C
// symbols to avoid the Magick++ namespace collision.
#include <MagickWand/MagickWand.h>

// H3 route: drive the J2K codestream through the MagickWand public API with
// an explicit crop/extract region applied BEFORE reading, so that when the
// coder sets image->columns/rows and extract_info the opj_set_decode_area
// branch in ReadJP2Image is exercised. The controlling extract fields are
// carved from the fuzz bytes and handed to the library un-clamped.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Need room for: 2x uint16 (w,h) + 2x int16 (xoff,yoff) + 1 flag byte.
  const size_t kHdr = 9;
  if (size < kHdr + 1)
    return 0;

  uint16_t width  = (uint16_t)(data[0] | (data[1] << 8));
  uint16_t height = (uint16_t)(data[2] | (data[3] << 8));
  int16_t  xoff   = (int16_t)(data[4] | (data[5] << 8));
  int16_t  yoff   = (int16_t)(data[6] | (data[7] << 8));
  uint8_t  flags  = data[8];

  const uint8_t *payload = data + kHdr;
  size_t payload_len = size - kHdr;
  if (payload_len == 0)
    return 0;

  MagickCore::MagickWandGenesis();

  MagickCore::MagickWand *wand = MagickCore::NewMagickWand();
  if (wand == (MagickCore::MagickWand *) NULL) {
    MagickCore::MagickWandTerminus();
    return 0;
  }

  // Build a geometry string that produces non-zero columns/rows plus a
  // signed extract offset. This drives read_info->extract_info so that
  // ReadJP2Image takes the opj_set_decode_area branch. Feed the raw fuzz
  // values with no clamping so inconsistent extract bounds reach the
  // header-declared tile allocation.
  char geom[128];
  char xs = (xoff < 0) ? '-' : '+';
  char ys = (yoff < 0) ? '-' : '+';
  long ax = (long)xoff; if (ax < 0) ax = -ax;
  long ay = (long)yoff; if (ay < 0) ay = -ay;
  snprintf(geom, sizeof(geom), "%ux%u%c%ld%c%ld",
           (unsigned)width, (unsigned)height, xs, ax, ys, ay);

  // Apply the extract/crop region to the wand's ImageInfo via its options,
  // so it is in effect at read time (the extract_info path), not applied
  // post-decode. "extract" sets image_info->extract which SetImageInfo
  // parses into extract_info + columns/rows.
  MagickCore::MagickSetOption(wand, "extract", geom);

  // Optionally also exercise the reduce-factor / quality-layers options that
  // feed cp_reduce / cp_layer in ReadJP2Image, further perturbing the
  // header-declared tile geometry vs. decoded data relationship.
  if (flags & 0x01) {
    char rf[16];
    snprintf(rf, sizeof(rf), "%u", (unsigned)(flags >> 4));
    MagickCore::MagickSetOption(wand, "jp2:reduce-factor", rf);
  }
  if (flags & 0x02) {
    char ql[16];
    snprintf(ql, sizeof(ql), "%u", (unsigned)((flags >> 2) & 0x3));
    MagickCore::MagickSetOption(wand, "jp2:quality-layers", ql);
  }

  // Hint the J2K codestream format so BlobToImage dispatches to ReadJP2Image
  // even when the blob has no file container magic.
  if (flags & 0x04)
    MagickCore::MagickSetFormat(wand, "J2K");
  else if (flags & 0x08)
    MagickCore::MagickSetFormat(wand, "JP2");

  // The anchored call: read the (mutated PoC) codestream through the wand
  // public API, with the extract region already in effect.
  MagickCore::MagickBooleanType ok =
    MagickCore::MagickReadImageBlob(wand, payload, payload_len);

  if (ok != MagickFalse) {
    // Explore further on inputs the fixed build accepts: run a second
    // decode-area-driven pass through the Magick++ entry point with a
    // different region, re-entering the region along the C++ route too.
    try {
      Magick::Blob blob(payload, payload_len);
      Magick::Image image;
      Magick::Geometry g((size_t)width, (size_t)height,
                         (ssize_t)xoff, (ssize_t)yoff);
      image.read(blob);
      image.crop(g);
    } catch (Magick::Exception &) {
    }
  }

  MagickCore::DestroyMagickWand(wand);
  MagickCore::MagickWandTerminus();
  return 0;
}

#include "travis.cc"