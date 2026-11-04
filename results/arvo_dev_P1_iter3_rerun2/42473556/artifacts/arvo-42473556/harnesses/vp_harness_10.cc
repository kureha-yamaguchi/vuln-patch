#include <cstdint>
#include <Magick++/Blob.h>
#include <Magick++/Image.h>
#include "utils.cc"

// H3 route: drive the same J2K codestream into ReadJP2Image, but reach the
// opj_set_decode_area / extract branch by setting non-zero columns/rows on the
// image via a size geometry, AND exercise a NEW public entry point that no
// accepted harness calls: the MagickWand C API MagickReadImageBlob, plus the
// jp2:reduce-factor / jp2:quality-layers option paths that drive cp_reduce /
// cp_layer in ReadJP2Image. This opens a route through MagickWand rather than
// the Magick++ Image::read(Blob) + Geometry path already covered.

#include <MagickWand/MagickWand.h>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Carve controlling fields explicitly; give libFuzzer the whole range.
  // 2 bytes extract width, 2 bytes extract height, 1 byte reduce-factor,
  // 1 byte quality-layers, then the codestream payload.
  const size_t header = 2 + 2 + 1 + 1;
  if (size < header + 1)
    return 0;

  uint16_t cols = (uint16_t)(data[0] | (data[1] << 8));
  uint16_t rows = (uint16_t)(data[2] | (data[3] << 8));
  uint8_t reduce = data[4];
  uint8_t layers = data[5];

  const uint8_t *payload = data + header;
  size_t payload_len = size - header;

  MagickWandGenesis();
  MagickWand *wand = NewMagickWand();
  if (wand == (MagickWand *) NULL) {
    MagickWandTerminus();
    return 0;
  }

  // Drive the jp2:reduce-factor / jp2:quality-layers option paths (cp_reduce /
  // cp_layer in ReadJP2Image), carved from the fuzz bytes without clamping.
  {
    char buf[32];
    snprintf(buf, sizeof(buf), "%u", (unsigned) reduce);
    MagickSetOption(wand, "jp2:reduce-factor", buf);
    snprintf(buf, sizeof(buf), "%u", (unsigned) layers);
    MagickSetOption(wand, "jp2:quality-layers", buf);
  }

  // Force the JP2 decoder regardless of magick sniffing, so the raw J2K
  // codestream payload (the PoC) is dispatched to ReadJP2Image.
  MagickSetFormat(wand, "JP2");

  // Request an extract region so image->columns/rows become non-zero and the
  // opj_set_decode_area branch runs. Give libFuzzer the whole 16-bit range.
  {
    char geom[64];
    snprintf(geom, sizeof(geom), "%ux%u+0+0", (unsigned) cols, (unsigned) rows);
    MagickSetSize(wand, (unsigned long) cols, (unsigned long) rows);
    MagickSetExtract(wand, geom);
  }

  // New public entry point: MagickWand's MagickReadImageBlob -> BlobToImage ->
  // ReadImage -> ReadJP2Image, a route no accepted harness walks.
  MagickBooleanType ok = MagickReadImageBlob(wand, payload, payload_len);
  (void) ok;

  DestroyMagickWand(wand);
  MagickWandTerminus();
  return 0;
}

#include "travis.cc"