#include <cstdint>
#include <Magick++/Blob.h>
#include <Magick++/Image.h>
#include "utils.cc"
#include "travis.cc"

// H3: ReadJP2Image via the extract/decode-area branch.
//
// In ReadJP2Image the block:
//     if ((image->columns != 0) && (image->rows != 0))
//       jp2_status=opj_set_decode_area(jp2_codec,jp2_image,
//         image->extract_info.x, image->extract_info.y,
//         image->extract_info.x+image->columns,
//         image->extract_info.y+image->rows);
// is only taken when the Image already has non-zero columns/rows before the
// JP2 decode runs.  That state is produced by the public ImageInfo "size" and
// "extract" options (the ImageInfo::size()/... geometry that AcquireImage
// copies onto the image, and extract_info set from the extract geometry).
//
// The crop_fuzzer reference harness never exercises this: it reads the blob
// with a default ImageInfo (columns/rows stay 0, so the opj_set_decode_area
// branch is skipped) and only crops AFTER decode.  Here we set the extract
// geometry and size on the Magick++ Image's imageInfo BEFORE read(), so the
// decode-area branch runs with fuzzer-controlled region-of-interest bounds.
// Those bounds are handed straight to opj_set_decode_area, which can select a
// region inconsistent with the header-declared tile allocation and drive the
// same out-of-bounds tile-component read along a path the opj_decode-only fix
// would miss.
//
// We carve the controlling fields (extract origin + size) explicitly from the
// fuzz bytes and give libFuzzer the full range (no clamping to "safe" values),
// then feed the remainder of the input as the JP2/J2K codestream so the PoC
// seed stays valid as the payload.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Need a few control bytes plus some payload.
  const size_t kHeader = 8;
  if (size < kHeader + 4)
    return 0;

  // Carve region-of-interest controls from the first 8 bytes.  These flow into
  // ImageInfo "size"/"extract" geometry, which AcquireImage copies onto the
  // Image as columns/rows/extract_info -> opj_set_decode_area args.
  const uint16_t roi_w = *reinterpret_cast<const uint16_t *>(data + 0);
  const uint16_t roi_h = *reinterpret_cast<const uint16_t *>(data + 2);
  const uint16_t roi_x = *reinterpret_cast<const uint16_t *>(data + 4);
  const uint16_t roi_y = *reinterpret_cast<const uint16_t *>(data + 6);

  // The remainder is the codestream, passed byte-for-byte as the PoC was.
  const Magick::Blob blob(data + kHeader, size - kHeader);

  // Build the extract geometry string: WxH+X+Y.  This sets image->columns,
  // image->rows and image->extract_info.{x,y} before the JP2 decode runs,
  // taking the opj_set_decode_area branch in ReadJP2Image.
  char geom[128];
  (void) snprintf(geom, sizeof(geom), "%ux%u+%u+%u",
                  (unsigned) roi_w, (unsigned) roi_h,
                  (unsigned) roi_x, (unsigned) roi_y);

  char sizegeom[64];
  (void) snprintf(sizegeom, sizeof(sizegeom), "%ux%u",
                  (unsigned) roi_w, (unsigned) roi_h);

  Magick::Image image;
  try {
    // Hint the codec so the blob is dispatched to the JP2 reader even when the
    // carved payload's leading bytes are a bare J2K codestream.
    image.magick("JP2");

    // Force the extract/decode-area path: give the ImageInfo a non-empty
    // size and an extract region.  These are the public option surfaces that
    // set image->columns/rows/extract_info consumed by opj_set_decode_area.
    image.size(Magick::Geometry(sizegeom));
    image.defineValue("jp2", "reduce-factor", "0");
    image.defineValue("jp2", "quality-layers", "0");

    // extract() on the Image sets the ImageInfo extract geometry used to
    // populate extract_info / columns / rows prior to decode.
    image.extract(Magick::Geometry(geom));

    image.read(blob);
  } catch (Magick::Exception &) {
    return 0;
  } catch (std::exception &) {
    return 0;
  }

  return 0;
}