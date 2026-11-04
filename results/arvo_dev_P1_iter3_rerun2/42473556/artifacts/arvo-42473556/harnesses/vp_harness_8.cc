#include <cstdint>

#include <Magick++/Blob.h>
#include <Magick++/Image.h>

#include "utils.cc"

// H3: ReadJP2Image via the extract/decode-area branch.
//
// ReadJP2Image calls opj_set_decode_area(...) only when image->columns and
// image->rows are non-zero (derived from image_info->size / extract geometry)
// and uses image->extract_info.{x,y} as the decode-area origin. The reference
// harness drives plain Image::read(blob) which leaves columns/rows at 0, so the
// opj_set_decode_area path is never exercised. Here we carve a crop/size
// geometry from the fuzz bytes and feed it through the read(Blob,Geometry,magick)
// public entry point (which populates imageInfo()->size, hence columns/rows and
// extract_info) BEFORE decode, opening the opj_set_decode_area route into the
// same trusted-geometry tile-component buffer.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Need some bytes for geometry fields plus a codestream payload.
  const size_t kHeader = 10;
  if (size < kHeader + 4) {
    return 0;
  }

  // Carve the decode-area controlling fields from the fuzz bytes. Give the
  // fuzzer the whole range (no clamping to "safe" values) so mismatched
  // extract bounds vs. header-declared tile allocation can be explored.
  uint16_t width  = (uint16_t)(data[0] | (data[1] << 8));
  uint16_t height = (uint16_t)(data[2] | (data[3] << 8));
  int16_t  xoff   = (int16_t)(data[4] | (data[5] << 8));
  int16_t  yoff   = (int16_t)(data[6] | (data[7] << 8));
  uint8_t  reduce = data[8];
  uint8_t  layers = data[9];

  // The remaining bytes are the raw J2K/JP2 codestream, passed to the API the
  // same way the reference harness does: as a Blob over (ptr, len), no length
  // prefix, no re-encoding.
  const uint8_t *payload = data + kHeader;
  size_t payload_len = size - kHeader;

  const Magick::Blob blob(payload, payload_len);

  // Build an extract/crop geometry with an explicit origin so that both the
  // image dimensions (columns/rows) and extract_info.{x,y} become non-zero,
  // routing ReadJP2Image through opj_set_decode_area.
  Magick::Geometry geom(width, height,
                        xoff < 0 ? (size_t)(-xoff) : (size_t)xoff,
                        yoff < 0 ? (size_t)(-yoff) : (size_t)yoff);
  geom.xNegative(xoff < 0);
  geom.yNegative(yoff < 0);

  try {
    Magick::Image image;

    // Drive the decode-area / reduce / quality-layers option state through the
    // public option API, exercising GetImageOption("jp2:reduce-factor") and
    // "jp2:quality-layers" inside ReadJP2Image (parameters.cp_reduce /
    // parameters.cp_layer) -- a path not touched by plain read(blob).
    char num[32];
    std::snprintf(num, sizeof(num), "%u", (unsigned)reduce);
    image.defineValue("jp2", "reduce-factor", std::string(num));
    std::snprintf(num, sizeof(num), "%u", (unsigned)layers);
    image.defineValue("jp2", "quality-layers", std::string(num));

    // Set the extract/size geometry on the imageInfo so that ReadImage ->
    // BlobToImage -> ReadJP2Image sees non-zero columns/rows and extract_info,
    // taking the opj_set_decode_area branch instead of the plain opj_decode
    // branch the original PoC used.
    image.size(geom);

    // Anchor: feed the same bytes to the real decode entry point. The magick
    // hint forces JP2/J2K dispatch so a raw codestream (as in the PoC) is
    // routed to ReadJP2Image even without a container signature.
    image.read(blob, geom, "JP2");
  } catch (Magick::Exception &) {
    // Library-level rejection is not a finding.
  }

  // Second pass: same payload, J2K magick hint, exercising the IsJ2K codec
  // selection (OPJ_CODEC_J2K) with the extract branch -- a sibling dispatch.
  try {
    Magick::Image image2;
    image2.size(geom);
    image2.read(blob, geom, "J2K");
  } catch (Magick::Exception &) {
  }

  return 0;
}

#include "travis.cc"