#include <cstdint>
#include <Magick++/Blob.h>
#include <Magick++/Image.h>
#include "utils.cc"

// H2: reach ReadJP2Image via Magick++ Image::read(Blob) with a non-zero
// extract region set on the ImageInfo (image->columns/rows != 0 before
// opj_decode), so the opj_set_decode_area branch runs. This drives the same
// jp2 codestream through a DIFFERENT decode-geometry path than the plain
// opj_decode route already covered, and exercises Magick::Image::read(Blob),
// Magick::Image::size() / extract(), which no accepted harness calls.
//
// The pixel-copy loop in ReadJP2Image still indexes
//   comps[i].data[(y/dy)*(columns/dx) + x/dx]
// using image->columns/rows, while opj_set_decode_area changes the per-
// component tile buffer dimensions. A size/extract mismatch overruns.
//
// We leave the SIZ fields (and now the extract geometry) owned by the fuzzer.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Need a few header bytes for the geometry + a codestream payload.
  // Layout: [w:2][h:2][ox:2][oy:2][ <raw jp2/j2k codestream> ]
  const size_t kHdr = 8;
  if (size < kHdr + 4)
    return 0;

  // Carve the extract region / size geometry from the first bytes. Give the
  // fuzzer the whole range (no clamping to "safe" values) so the mismatch
  // between declared geometry and the decoded per-component buffers is
  // explorable.
  uint16_t w  = (uint16_t)(data[0] | (data[1] << 8));
  uint16_t h  = (uint16_t)(data[2] | (data[3] << 8));
  uint16_t ox = (uint16_t)(data[4] | (data[5] << 8));
  uint16_t oy = (uint16_t)(data[6] | (data[7] << 8));

  const uint8_t *payload = data + kHdr;
  size_t payload_len = size - kHdr;

  // The remainder is the raw codestream, spliced in verbatim so the recorded
  // PoC's SIZ marker (ff 51 ...) is preserved when the seed is mutated.
  const Magick::Blob blob(payload, payload_len);

  Magick::Image image;
  try {
    // Make the coder take the decode-area branch: a non-zero columns/rows on
    // the ImageInfo makes ReadJP2Image call opj_set_decode_area with
    // extract_info.x/y + columns/rows. In Magick++ this is expressed as a
    // size geometry on the Image (which populates image_info->extract and
    // columns/rows for the reader).
    if (w != 0 && h != 0) {
      Magick::Geometry g(w, h, ox, oy);
      g.aspect(false);
      image.size(g);
    }

    // Route in: Magick::Image::read(const Blob&) -> BlobToImage -> ReadImage
    // -> ReadJP2Image, this time with the extract/decode-area state primed.
    image.read(blob);
  } catch (Magick::Exception &) {
    return 0;
  } catch (std::exception &) {
    return 0;
  }
  return 0;
}

#include "travis.cc"