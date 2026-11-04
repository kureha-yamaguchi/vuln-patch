#include <cstdint>

#include <Magick++/Blob.h>
#include <Magick++/Image.h>

#include "utils.cc"

// Reach the MagickWand public entry point MagickReadImageBlob, a route into
// BlobToImage -> ReadImage -> ReadJP2Image distinct from Magick::Image::read.
// Drive the extract/decode-area branch (H3) by setting size/extract options on
// the wand's image info before the blob read so opj_set_decode_area runs.
#include <MagickWand/MagickWand.h>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Need a couple of control words for the extract geometry plus a payload.
  // Layout: [u16 width][u16 height][i16 xoff][i16 yoff][payload...]
  const size_t header = 2 + 2 + 2 + 2;
  if (size < header + 1) {
    return 0;
  }

  uint16_t width  = (uint16_t)(data[0] | (data[1] << 8));
  uint16_t height = (uint16_t)(data[2] | (data[3] << 8));
  int16_t  xoff   = (int16_t)(data[4] | (data[5] << 8));
  int16_t  yoff   = (int16_t)(data[6] | (data[7] << 8));

  const uint8_t *payload = data + header;
  size_t payload_len = size - header;

  MagickCore::MagickWandGenesis();

  MagickCore::MagickWand *wand = MagickCore::NewMagickWand();
  if (wand == (MagickCore::MagickWand *) NULL) {
    MagickCore::MagickWandTerminus();
    return 0;
  }

  // Build an extract geometry string "<w>x<h>+<x>+<y>" and set it so that
  // ReadJP2Image sees non-zero image->columns/rows and extract_info, taking
  // the opj_set_decode_area branch with fuzzer-controlled region bounds.
  {
    char geom[128];
    snprintf(geom, sizeof(geom), "%ux%u%+d%+d",
             (unsigned) width, (unsigned) height, (int) xoff, (int) yoff);
    // MagickSetExtract routes into image_info->extract -> extract_info.
    (void) MagickCore::MagickSetExtract(wand, geom);

    // Also set a size hint; some coders consult image_info->size.
    char sz[64];
    snprintf(sz, sizeof(sz), "%ux%u", (unsigned) width, (unsigned) height);
    (void) MagickCore::MagickSetSize(wand, (size_t) width, (size_t) height);

    // Exercise the reduce-factor / quality-layers options that ReadJP2Image
    // reads via GetImageOption; derive from payload bytes so the fuzzer can
    // vary the resolution/reduce geometry that drives tile allocation.
    char rf[16];
    snprintf(rf, sizeof(rf), "%u", (unsigned) (payload[0] & 0x07));
    (void) MagickCore::MagickSetImageOption(wand, "jp2", "reduce-factor", rf);
    char ql[16];
    snprintf(ql, sizeof(ql), "%u",
             (unsigned) (payload_len > 1 ? (payload[1] & 0x0f) : 0u));
    (void) MagickCore::MagickSetImageOption(wand, "jp2", "quality-layers", ql);
  }

  // Anchor: the same raw codestream bytes as the reference harness payload,
  // handed to the real public blob reader so BlobToImage -> ReadImage ->
  // ReadJP2Image run. The PoC payload remains byte-identical (no re-encoding).
  MagickCore::MagickBooleanType ok =
      MagickCore::MagickReadImageBlob(wand,
                                      (const void *) payload,
                                      (size_t) payload_len);

  if (ok != MagickCore::MagickFalse) {
    // Touch the decoded result along the wand path so a successful decode
    // continues doing real work on the fixed build rather than stopping dead.
    (void) MagickCore::MagickGetImageWidth(wand);
    (void) MagickCore::MagickGetImageHeight(wand);
    (void) MagickCore::MagickResetIterator(wand);
  }

  wand = MagickCore::DestroyMagickWand(wand);
  MagickCore::MagickWandTerminus();
  return 0;
}

#include "travis.cc"