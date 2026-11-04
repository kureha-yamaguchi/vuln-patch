#include <cstdint>
#include <Magick++/Blob.h>
#include <Magick++/Image.h>
#include "utils.cc"

// H3: ReadJP2Image via the extract/decode-area branch.
//
// ReadJP2Image only takes the opj_set_decode_area path when
// image->columns and image->rows are non-zero (set from the ImageInfo
// "size" geometry) and uses image->extract_info (set from the ImageInfo
// "extract" geometry / crop). To reach that branch we must drive the
// blob through the public Magick++ API with BOTH a size and an extract
// geometry configured on the ImageInfo BEFORE the decode happens.
//
// The reference harness calls image.read(blob) with a default ImageInfo,
// which goes down the plain opj_decode branch. We instead set
// image.size(...) and image.extract(...)-equivalent options on the
// Image's ImageInfo so that ReadJP2Image computes non-zero columns/rows
// and extract_info and calls opj_set_decode_area with attacker-derived
// coordinates, then opj_decode runs against the (mismatched) decode area.
//
// Route-in functions NOT used by the existing harness: Image::size,
// Image::defineValue / Image::option-style configuration via the
// public Magick++ Image attribute API, plus the extract geometry
// string. These drive a distinct code path (opj_set_decode_area)
// inside ReadJP2Image that the plain read() path never exercises.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Carve controlling geometry fields explicitly from the fuzz bytes so
  // libFuzzer can mutate them across their full range (do NOT clamp to
  // "safe" values -- the whole point is to feed opj_set_decode_area
  // inconsistent extract bounds versus the header-declared tile
  // allocation).
  if (size < 8) {
    return 0;
  }

  const uint16_t size_w = *reinterpret_cast<const uint16_t *>(data);
  const uint16_t size_h = *reinterpret_cast<const uint16_t *>(data + 2);
  const uint16_t ext_x  = *reinterpret_cast<const uint16_t *>(data + 4);
  const uint16_t ext_y  = *reinterpret_cast<const uint16_t *>(data + 6);

  const Magick::Blob blob(data + 8, size - 8);

  Magick::Image image;

  // Configure a "size" geometry on the image's ImageInfo. ReadJP2Image
  // reads image->columns / image->rows from this; when both are non-zero
  // it enters the opj_set_decode_area branch instead of plain opj_decode.
  // Width/Height come straight from the fuzz input (unclamped).
  try {
    image.size(Magick::Geometry(
        static_cast<size_t>(size_w == 0 ? 1 : size_w),
        static_cast<size_t>(size_h == 0 ? 1 : size_h),
        static_cast<ssize_t>(ext_x),
        static_cast<ssize_t>(ext_y)));
  } catch (Magick::Exception &) {
    return 0;
  }

  // Set an extract geometry option: this becomes image->extract_info and
  // drives the x/y offsets passed to opj_set_decode_area. We build the
  // geometry string from the fuzz-derived coordinates so the region of
  // interest can be made inconsistent with the allocated tile buffer.
  try {
    char geom[128];
    // WxH+X+Y form; sizes reused so the decode area is offset by the
    // attacker-controlled extract origin relative to the size geometry.
    std::snprintf(geom, sizeof(geom), "%ux%u+%d+%d",
                  (unsigned)(size_w == 0 ? 1 : size_w),
                  (unsigned)(size_h == 0 ? 1 : size_h),
                  (int)(int16_t)ext_x,
                  (int)(int16_t)ext_y);
    image.defineValue("jp2", "reduce-factor", "0");
    image.defineValue("jp2", "quality-layers", "1");
    // crop geometry -> populates extract_info used by ReadJP2Image.
    image.crop(Magick::Geometry(geom));
  } catch (Magick::Exception &) {
    // crop before read is fine to fail; keep going so the read path
    // still sees the size geometry.
  }

  // Now drive the SAME codestream bytes into the decode-area branch of
  // ReadJP2Image via the public read() entry point. With size/extract
  // configured, ReadJP2Image calls opj_set_decode_area(...) with the
  // extract_info-derived coordinates and then opj_decode, exercising the
  // route H3 targets.
  try {
    image.read(blob);
  } catch (Magick::Exception &) {
    return 0;
  }

  // If it somehow decoded without crashing, exercise a trivial pixel
  // access path to keep the region warm on the fixed build.
  try {
    (void) image.columns();
    (void) image.rows();
  } catch (Magick::Exception &) {
    return 0;
  }

  return 0;
}

#include "travis.cc"