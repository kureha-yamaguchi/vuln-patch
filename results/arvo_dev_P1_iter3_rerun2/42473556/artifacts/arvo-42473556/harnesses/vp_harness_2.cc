#include <cstdint>
#include <Magick++/Blob.h>
#include <Magick++/Image.h>
#include "utils.cc"

// H3: ReadJP2Image via the extract/decode-area branch (opj_set_decode_area).
//
// In ReadJP2Image, when image->columns and image->rows are both non-zero the
// code calls opj_set_decode_area() with coordinates derived from
// image->extract_info.{x,y} plus the requested columns/rows, and only THEN
// runs opj_decode().  That region-of-interest geometry is applied while the
// tile-component buffer is still allocated from the header-declared SIZ/tile
// geometry, so a mismatch between the requested extract region and the real
// tile geometry indexes the tile-component data out of bounds.
//
// The reference crop_fuzzer only ever calls image.read() then image.crop();
// crop() operates on the already-decoded image and never feeds the extract
// region back into the JP2 decoder.  To reach the opj_set_decode_area branch
// we must make image->columns / image->rows non-zero and image->extract_info
// populated *before* read() calls the coder.  Magick++ exposes this through
// ImageInfo size + extract geometry, set via Image::size() and Image::read()
// with a density/extract style geometry carried on the ImageInfo.
//
// We carve the controlling extract-region fields (x, y, w, h) directly out of
// the fuzz bytes and hand libFuzzer the whole 16-bit range for each — never
// clamped to "safe" values — so mutations explore geometries inconsistent
// with the header-declared tile allocation.  The remaining bytes are the JP2
// codestream, passed verbatim as a Blob exactly as the reference harness does,
// keeping the recorded PoC a valid seed.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // 4 x uint16_t of carved geometry: x, y, width, height.
  const size_t kHeader = 4 * sizeof(uint16_t);
  if (size < kHeader + 1)
    return 0;

  uint16_t ex_x = *reinterpret_cast<const uint16_t *>(data + 0);
  uint16_t ex_y = *reinterpret_cast<const uint16_t *>(data + 2);
  uint16_t ex_w = *reinterpret_cast<const uint16_t *>(data + 4);
  uint16_t ex_h = *reinterpret_cast<const uint16_t *>(data + 6);

  // Payload is the JP2/J2K codestream, passed verbatim (no re-encoding) so the
  // recorded PoC remains a valid seed for the anchored decode path.
  const Magick::Blob blob(data + kHeader, size - kHeader);

  // Build a geometry string that drives ImageInfo->extract_info and
  // image->columns/rows into the decoder.  Width/height non-zero are what
  // flip ReadJP2Image into the opj_set_decode_area branch; x/y populate
  // extract_info.  Give the full carved range (0 counts as "unset", which is
  // itself an interesting edge the fuzzer may hit).
  char geom[128];
  (void) snprintf(geom, sizeof(geom), "%ux%u+%u+%u",
                  (unsigned) ex_w, (unsigned) ex_h,
                  (unsigned) ex_x, (unsigned) ex_y);

  Magick::Image image;
  try {
    // Set the size/extract geometry on the ImageInfo *before* reading, so the
    // coder sees non-zero columns/rows and a populated extract_info.  size()
    // feeds ImageInfo size which SetImageInfo propagates into image geometry;
    // the "+x+y" offset lands in extract_info via the geometry parse.
    image.size(Magick::Geometry(geom));

    // Primary anchored route: decode the JP2 codestream via the extract /
    // decode-area branch.  On the vulnerable build this is where the
    // header-declared tile geometry vs. requested region mismatch reads past
    // the tile-component buffer.
    image.read(blob);
  } catch (Magick::Exception &) {
    return 0;
  } catch (std::exception &) {
    return 0;
  }

  // If the decode path survived (fixed build, or a geometry that happened to
  // be consistent), exercise the decoded raster so a silently-wrong region
  // decode still touches pixel memory under the sanitizer.
  try {
    image.crop(Magick::Geometry(geom));
    (void) image.columns();
    (void) image.rows();
  } catch (Magick::Exception &) {
    return 0;
  } catch (std::exception &) {
    return 0;
  }

  return 0;
}

#include "travis.cc"