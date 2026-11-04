#include <cstdint>
#include <Magick++/Blob.h>
#include <Magick++/Image.h>
#include "utils.cc"

#include <MagickWand/MagickWand.h>

#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

// H3: ReadJP2Image via extract/decode-area branch (opj_set_decode_area).
//
// Route: drive the JP2 codestream through the MagickWand public C API
// (MagickReadImageBlob) rather than Magick++ Image::read. Before reading,
// set the "size" option and an "extract" crop geometry on the wand's
// ImageInfo so that when ReadJP2Image runs, image->columns/rows are
// non-zero and image->extract_info is populated -> opj_set_decode_area
// is called with fuzz-controlled region-of-interest coordinates that may
// be inconsistent with the header-declared tile allocation.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Need at least the carve header plus some codestream bytes.
  if (size < 10) {
    return 0;
  }

  // Carve the controlling fields explicitly from the fuzz bytes; hand
  // libFuzzer the whole range (no clamping to "safe" values).
  uint16_t ew = (uint16_t)(data[0] | (data[1] << 8));   // extract width
  uint16_t eh = (uint16_t)(data[2] | (data[3] << 8));   // extract height
  int16_t  ex = (int16_t)(data[4] | (data[5] << 8));    // extract x offset
  int16_t  ey = (int16_t)(data[6] | (data[7] << 8));    // extract y offset

  const uint8_t *payload = data + 8;
  size_t payload_len = size - 8;

  MagickWandGenesis();

  MagickWand *wand = NewMagickWand();
  if (wand == (MagickWand *) NULL) {
    MagickWandTerminus();
    return 0;
  }

  // Force the JP2/J2K coder regardless of magick sniffing.
  (void) MagickSetFormat(wand, "J2K");

  // Set a crop/size geometry so ReadJP2Image sees non-zero columns/rows
  // and a populated extract_info -> the opj_set_decode_area branch.
  {
    char size_geom[64];
    (void) snprintf(size_geom, sizeof(size_geom), "%ux%u", (unsigned)ew, (unsigned)eh);
    (void) MagickSetOption(wand, "size", size_geom);

    // "extract" drives image->extract_info and image->columns/rows in the
    // reader setup path. Build a full WxH+X+Y geometry from the carved fields.
    char extract_geom[96];
    (void) snprintf(extract_geom, sizeof(extract_geom), "%ux%u%+d%+d",
                    (unsigned)ew, (unsigned)eh, (int)ex, (int)ey);
    (void) MagickSetOption(wand, "extract", extract_geom);

    // Also exercise the reduce-factor / quality-layers options that feed
    // cp_reduce / cp_layer inside ReadJP2Image, varying tile geometry use.
    char rf[16];
    (void) snprintf(rf, sizeof(rf), "%u", (unsigned)(data[8] & 0x07));
    (void) MagickSetOption(wand, "jp2:reduce-factor", rf);
    char ql[16];
    (void) snprintf(ql, sizeof(ql), "%u", (unsigned)(data[9] & 0x0f));
    (void) MagickSetOption(wand, "jp2:quality-layers", ql);
  }

  // Anchor: drive the same codestream bytes (unmodified) into the reader,
  // now through the extract/decode-area route rather than the plain decode.
  MagickBooleanType ok =
      MagickReadImageBlob(wand, (const void *) payload, payload_len);

  if (ok != MagickFalse) {
    // Touch the decoded result along this route to keep the path "real"
    // on the fixed build (where the original crash is gone).
    (void) MagickGetImageWidth(wand);
    (void) MagickGetImageHeight(wand);
  }

  DestroyMagickWand(wand);
  MagickWandTerminus();
  return 0;
}

#include "travis.cc"