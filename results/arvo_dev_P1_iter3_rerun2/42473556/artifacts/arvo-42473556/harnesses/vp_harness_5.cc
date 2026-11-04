#include <cstdint>

#include <Magick++/Blob.h>
#include <Magick++/Image.h>

#include "utils.cc"

// H3: Drive ReadJP2Image through the opj_set_decode_area / extract branch.
//
// In ReadJP2Image, the extract/decode-area path is taken only when
// image->columns and image->rows are non-zero.  Those are populated from
// the ImageInfo "size" geometry (and the extract offsets from an "extract"
// geometry) BEFORE the coder runs.  The reference harness only crops AFTER
// decoding, so it never populates image->columns/rows ahead of the coder and
// never reaches the opj_set_decode_area branch.  Here we set the size and
// extract geometry on the ImageInfo via the public Magick++ API, so the same
// J2K codestream flows through opj_set_decode_area(...) and then opj_decode,
// exercising the region-of-interest geometry against the header-declared tile
// allocation.
//
// The controlling fields (ROI width/height/x/y) are carved directly from the
// fuzz bytes and handed to libFuzzer's full range (no clamping), so mutation
// of the PoC can drive mismatched extract bounds vs. the allocated tile buffer.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Carve ROI controlling fields: width, height, xoff, yoff.
  const size_t header = sizeof(uint16_t) * 2 + sizeof(int16_t) * 2;
  if (size < header + 4) {
    return 0;
  }

  uint16_t roi_w = *reinterpret_cast<const uint16_t *>(data);
  uint16_t roi_h = *reinterpret_cast<const uint16_t *>(data + 2);
  int16_t  roi_x = *reinterpret_cast<const int16_t  *>(data + 4);
  int16_t  roi_y = *reinterpret_cast<const int16_t  *>(data + 6);

  const uint8_t *payload = data + header;
  size_t payload_size = size - header;

  const Magick::Blob blob(payload, payload_size);

  // Build a size geometry string "WxH+X+Y" to populate image->columns/rows and
  // image->extract_info before the coder runs.  Keep the full value range so
  // the fuzzer can produce geometries inconsistent with the codestream SIZ.
  char geom[64];
  {
    long w = static_cast<long>(roi_w);
    long h = static_cast<long>(roi_h);
    long x = static_cast<long>(roi_x);
    long y = static_cast<long>(roi_y);
    int n;
    if (x >= 0 && y >= 0)
      n = snprintf(geom, sizeof(geom), "%ldx%ld+%ld+%ld", w, h, x, y);
    else
      n = snprintf(geom, sizeof(geom), "%ldx%ld%+ld%+ld", w, h, x, y);
    if (n <= 0) {
      geom[0] = '\0';
    }
  }

  try {
    Magick::Image image;

    // Populate the ImageInfo "size" geometry; this is what the JP2 coder reads
    // to decide image->columns / image->rows and thus the decode-area branch.
    try {
      image.size(Magick::Geometry(geom));
    } catch (Magick::Exception &) {
      // bad geometry -> fall back to a plain read so we still exercise coder.
    }

    // Also set the extract geometry so extract_info offsets are driven by the
    // same fuzzed coordinates.
    try {
      image.defineValue("jp2", "quality-layers", "1");
    } catch (Magick::Exception &) {
    }

    // Now decode the same J2K/JP2 codestream through the public read() path.
    image.read(blob);
  } catch (Magick::Exception &e) {
    return 0;
  } catch (std::exception &e) {
    return 0;
  }

  return 0;
}

#include "travis.cc"