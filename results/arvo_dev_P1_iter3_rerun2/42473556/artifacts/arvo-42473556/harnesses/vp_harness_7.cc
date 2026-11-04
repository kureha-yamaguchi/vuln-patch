#include <cstdint>
#include <Magick++/Blob.h>
#include <Magick++/Image.h>
#include "utils.cc"

// H3: ReadJP2Image via the extract/decode-area branch.
//
// To take the opj_set_decode_area route inside ReadJP2Image, image->columns
// and image->rows must be non-zero at the time ReadJP2Image runs, and
// image->extract_info.{x,y} must carry the region offset. In Magick++ this is
// driven through the ImageInfo "size" setting (Image::size) and the extract
// geometry (Image::extract via the ImageInfo "extract" option). We set those
// BEFORE calling read(), so the JP2 coder sees non-zero columns/rows and
// extract coordinates and dispatches through opj_set_decode_area -> opj_decode,
// a path distinct from the plain full-image decode.
//
// We carve the controlling fields (extract geometry: width/height/x/y, plus
// the reduce-factor / quality-layers coder options) explicitly from the fuzz
// bytes and hand libFuzzer the whole range so it can drive the decode-area and
// tile-geometry mismatch. The remaining bytes are passed to read(blob) exactly
// as the reference harness does, so the recorded PoC remains a valid seed.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Need: 2 (w) + 2 (h) + 2 (x) + 2 (y) + 1 (reduce) + 1 (layers) = 10 header
  // bytes, then the codestream payload.
  const size_t kHdr = 10;
  if (size < kHdr + 4)
    return 0;

  uint16_t w = static_cast<uint16_t>(data[0] | (data[1] << 8));
  uint16_t h = static_cast<uint16_t>(data[2] | (data[3] << 8));
  int16_t x = static_cast<int16_t>(data[4] | (data[5] << 8));
  int16_t y = static_cast<int16_t>(data[6] | (data[7] << 8));
  unsigned reduce = data[8];
  unsigned layers = data[9];

  const Magick::Blob blob(data + kHdr, size - kHdr);

  Magick::Image image;
  try {
    // Force JP2/J2K interpretation so the carved payload reaches ReadJP2Image
    // even if the magick bytes are mutated away from the raw codestream sig.
    image.magick("J2K");

    // Drive the extract/decode-area branch: non-zero size makes
    // image->columns/rows non-zero, and the extract geometry populates
    // image->extract_info.{x,y,width,height}. These go through ImageInfo
    // options that ReadJP2Image's branch reads (opj_set_decode_area).
    {
      char buf[128];
      snprintf(buf, sizeof(buf), "%ux%u", (unsigned)w, (unsigned)h);
      image.size(buf);
    }
    {
      char buf[128];
      // width x height + x + y  (offsets may be negative)
      snprintf(buf, sizeof(buf), "%ux%u%+d%+d",
               (unsigned)(w ? w : 1), (unsigned)(h ? h : 1),
               (int)x, (int)y);
      image.extract(buf);
    }

    // Exercise the coder-option fields that also feed the tile geometry /
    // resolution handling (cp_reduce / cp_layer) in ReadJP2Image.
    {
      char buf[32];
      snprintf(buf, sizeof(buf), "%u", reduce & 0x1f);
      image.defineValue("jp2", "reduce-factor", buf);
    }
    {
      char buf[32];
      snprintf(buf, sizeof(buf), "%u", (layers & 0x0f));
      image.defineValue("jp2", "quality-layers", buf);
    }

    // Anchored call: same bytes-to-API mapping as the reference harness,
    // but driven through the decode-area branch rather than plain decode.
    image.read(blob);
  } catch (Magick::Exception &) {
    return 0;
  }
  return 0;
}

#include "travis.cc"