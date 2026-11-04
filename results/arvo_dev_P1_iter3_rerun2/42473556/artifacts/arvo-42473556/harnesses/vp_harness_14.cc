#include <cstdint>

#include <Magick++/Blob.h>
#include <Magick++/Image.h>

#include "utils.cc"

#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>

// H3: ReadJP2Image via the extract/decode-area branch.
//
// In ReadJP2Image, when image->columns and image->rows are non-zero the coder
// calls opj_set_decode_area(...) using image->extract_info.x/y and
// image->columns/rows, then runs opj_decode. We drive image->columns/rows and
// extract_info by giving Magick++ a crop/size geometry together with the JP2
// blob (the Image::read(const Geometry&, const Blob&) overload sets a size on
// the ImageInfo which the coder uses as the extract region). We also set the
// jp2:reduce-factor / jp2:quality-layers options (cp_reduce / cp_layer) which
// change the resolution/layer geometry relative to the header-declared tile
// buffer allocation. Every controlling field is carved directly from the fuzz
// bytes and handed to libFuzzer's full range, not clamped.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Need a small header to carve the extract-area geometry and options.
  // Layout: [w:2][h:2][xoff:2][yoff:2][reduce:1][layers:1] then JP2 payload.
  const size_t kHeader = 2 + 2 + 2 + 2 + 1 + 1;
  if (size < kHeader + 4) {
    return 0;
  }

  uint16_t w = (uint16_t)(data[0] | (data[1] << 8));
  uint16_t h = (uint16_t)(data[2] | (data[3] << 8));
  int16_t xoff = (int16_t)(data[4] | (data[5] << 8));
  int16_t yoff = (int16_t)(data[6] | (data[7] << 8));
  uint8_t reduce = data[8];
  uint8_t layers = data[9];

  const uint8_t *payload = data + kHeader;
  size_t payload_len = size - kHeader;

  // Anchor: the same bytes-to-blob mapping as the reference harness, just with
  // our header stripped off. The PoC codestream flows through unchanged.
  const Magick::Blob blob(payload, payload_len);

  Magick::Image image;

  try {
    // Set the JP2-specific options so ReadJP2Image's cp_reduce / cp_layer
    // branches run. defineValue puts "jp2:reduce-factor" /
    // "jp2:quality-layers" into the ImageInfo options, which GetImageOption
    // then reads inside ReadJP2Image.
    char rf[16];
    char ql[16];
    std::snprintf(rf, sizeof(rf), "%u", (unsigned)reduce);
    std::snprintf(ql, sizeof(ql), "%u", (unsigned)(layers == 0 ? 1 : layers));
    image.defineValue("jp2", "reduce-factor", rf);
    image.defineValue("jp2", "quality-layers", ql);

    // Build an extract/crop geometry whose width/height become image->columns /
    // image->rows and whose x/y offsets feed image->extract_info, driving
    // opj_set_decode_area along the H3 branch. Full fuzz range, unclamped.
    Magick::Geometry geom((size_t)(w == 0 ? 1 : w),
                          (size_t)(h == 0 ? 1 : h),
                          (ssize_t)xoff, (ssize_t)yoff);

    // The (Geometry, Blob) read overload applies the geometry as the ImageInfo
    // size/extract region before dispatching to the JP2 coder, so the
    // decode-area branch in ReadJP2Image is exercised instead of the plain
    // opj_decode-only path.
    image.read(geom, blob);
  } catch (Magick::Exception &) {
    return 0;
  } catch (std::exception &) {
    return 0;
  }

  return 0;
}

#include "travis.cc"