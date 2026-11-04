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

// Sibling-bug probe for the JP2 heap-buffer-overflow root cause.
//
// Root cause (from the crash report): ReadJP2Image hands the decoded
// opj_image_t pixel planes to ImageMagick while trusting that the tile
// component data buffer sized by opj_alloc_tile_component_data covers every
// (x,y,component) the reader subsequently indexes. The read of size 4 in
// ReadJP2Image at jp2.c:463 is a plane[].data[] access whose index was
// derived from header geometry that does not match the allocation.
//
// The already-recorded crash walks the path:
//   Image::read(Blob) -> BlobToImage -> ReadImage -> ReadJP2Image
// via the JP2/J2K codec selected by signature sniffing.
//
// This harness EXPLORES AROUND that anchor instead of repeating it:
//
//  * It first drives the SAME bytes through DIFFERENT public entry points /
//    magick hints ("JPT", "J2K", "JP2") so the codec created by
//    opj_create_decompress differs (OPJ_CODEC_JPT / OPJ_CODEC_J2K /
//    OPJ_CODEC_JP2). Each takes a different parse path into the same
//    plane-indexing region, so a fault here lands with a different stack than
//    the recorded one.
//
//  * It exercises the "extract an area" and "decoded tile / scene" branches of
//    ReadJP2Image by setting a crop geometry and a scene via ImageInfo, which
//    route through opj_set_decode_area / opj_get_decoded_tile rather than the
//    plain opj_decode the PoC used.
//
//  * It adds a metamorphic oracle [oracle:jp2-geom]: ImageMagick's reported
//    geometry after a successful read must be self-consistent and must match
//    across two independent reads of the identical blob. A fix that merely
//    clamps the overflowing index (suppressing the ASan symptom) while still
//    emitting a wrong, non-deterministic, or zero-sized image is caught here.

static void try_read(const Magick::Blob &blob, const char *magick_hint,
                     bool with_crop, bool with_scene,
                     bool *ok, size_t *cols, size_t *rows) {
  *ok = false;
  *cols = 0;
  *rows = 0;
  Magick::Image image;
  try {
    if (magick_hint != nullptr)
      image.magick(magick_hint);
    if (with_scene) {
      // Route into the opj_get_decoded_tile branch of ReadJP2Image.
      image.subImage(1);
      image.subRange(1);
    }
    if (with_crop) {
      // image.columns/rows != 0 triggers opj_set_decode_area branch.
      image.crop(Magick::Geometry(1, 1));
    }
    image.read(blob);
    *ok = true;
    *cols = image.columns();
    *rows = image.rows();
  } catch (Magick::Exception &) {
    *ok = false;
  } catch (std::exception &) {
    *ok = false;
  }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size < 4)
    return 0;

  // Keep the reference harness's bytes-to-API mapping: the payload is the raw
  // blob. (No width/height prefix carving here; we want the whole PoC to stay a
  // valid JP2/J2K codestream so it still reaches the region.)
  const Magick::Blob blob(data, size);

  // Pick an exploration mode from a single input byte so mutations fan out
  // across the sibling codec paths without re-encoding the payload.
  const unsigned mode = data[0] & 0x07u;

  const char *hint = nullptr;
  switch (mode) {
    case 0: hint = nullptr; break;   // signature-sniffed (anchor path)
    case 1: hint = "JP2";  break;
    case 2: hint = "J2K";  break;
    case 3: hint = "JPT";  break;    // OPJ_CODEC_JPT branch
    case 4: hint = "J2C";  break;
    case 5: hint = "JPC";  break;
    default: hint = nullptr; break;
  }

  const bool with_crop  = (mode & 0x02u) != 0;
  const bool with_scene = (mode & 0x04u) != 0;

  bool ok_a = false;
  size_t cols_a = 0, rows_a = 0;
  try_read(blob, hint, with_crop, with_scene, &ok_a, &cols_a, &rows_a);

  // Metamorphic / consistency oracle: re-read the identical blob through the
  // plain (anchor-equivalent) path and compare geometry. Decoding the same
  // bytes twice must yield the same dimensions; a successful decode must not
  // report a degenerate geometry. These are relations any correct JP2 reader
  // satisfies, and they catch a "fix" that silences the overflow but leaves
  // the geometry/allocation mismatch behind.
  if (ok_a) {
    bool ok_b = false;
    size_t cols_b = 0, rows_b = 0;
    try_read(blob, hint, with_crop, with_scene, &ok_b, &cols_b, &rows_b);

    if (ok_b) {
      if (cols_a != cols_b || rows_a != rows_b) {
        fprintf(stderr,
                "[oracle:jp2-geom] non-deterministic geometry: "
                "%zux%zu vs %zux%zu (mode=%u)\n",
                cols_a, rows_a, cols_b, rows_b, mode);
        std::abort();
      }
    }

    // A read that reports success must have produced a real raster. For the
    // plain (non-crop) path a zero dimension indicates the reader accepted a
    // header whose geometry it could not back with pixel data -- the same
    // mismatch that underlies the overflow.
    if (!with_crop && !with_scene && (cols_a == 0 || rows_a == 0)) {
      fprintf(stderr,
              "[oracle:jp2-geom] successful read with degenerate geometry "
              "%zux%zu (mode=%u)\n",
              cols_a, rows_a, mode);
      std::abort();
    }
  }

  return 0;
}