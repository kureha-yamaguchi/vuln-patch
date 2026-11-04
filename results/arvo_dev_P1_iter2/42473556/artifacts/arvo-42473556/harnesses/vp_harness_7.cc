#include <cstdint>
#include <Magick++/Blob.h>
#include <Magick++/Image.h>
#include "utils.cc"
#include "travis.cc"

#include <cstddef>
#include <string>

// Root-cause probe for the ReadJP2Image heap-buffer-overflow at jp2.c:463.
// That line reads opj component data while assuming the decoded component
// buffers cover the whole image grid. The buffers are sized by
// opj_alloc_tile_component_data. Any decode mode that changes how big those
// buffers are can break the same assumption:
//   - a tile-only decode (opj_get_decoded_tile, selected by scene/number_scenes)
//   - a reduce factor (cp_reduce)
//   - a decode area (opj_set_decode_area, selected by image->columns/rows)
//
// The whole fuzz input is passed as the blob, unchanged, so the recorded J2K
// PoC (which starts with ff 4f ff 51) stays a valid seed. Mode-selection bits
// come from the last byte of the input, so no prefix is consumed.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *Data, size_t Size) {
  if (Size < 4)
    return 0;

  const Magick::Blob blob(Data, Size);
  const uint8_t sel = Data[Size - 1];

  // Route 1: header-only ping. image->ping is true, so no opj_decode runs,
  // but the header and component metadata are still exercised.
  try {
    Magick::Image p;
    p.ping(blob);
  } catch (Magick::Exception &e) {
  }

  // Route 2: single-tile decode. With number_scenes != 0 and scene != 0,
  // ReadJP2Image calls opj_get_decoded_tile, so the component buffers are
  // sized to one tile rather than the full image.
  try {
    Magick::Image t;
    t.subImage(static_cast<size_t>(1 + (sel & 0x03)));
    t.subRange(1);
    t.read(blob);
    if (t.columns() > 0 && t.rows() > 0)
      t.crop(Magick::Geometry(t.columns() / 2 + 1, t.rows() / 2 + 1));
  } catch (Magick::Exception &e) {
  }

  // Route 3: reduce factor, plus an optional decode area. A reduce factor
  // shrinks the component buffers. A non-zero size sets image->columns/rows,
  // which triggers opj_set_decode_area.
  try {
    Magick::Image r;
    r.defineValue("jp2", "reduce-factor",
                  std::to_string(static_cast<int>((sel >> 4) & 0x03)));
    if (sel & 0x08) {
      r.defineValue("jp2", "quality-layers",
                    std::to_string(static_cast<int>((sel >> 6) & 0x03)));
    }
    if (sel & 0x04) {
      r.size(Magick::Geometry(1 + (sel & 0x07), 1 + ((sel >> 3) & 0x07)));
    }
    r.read(blob);
    if (r.columns() > 0 && r.rows() > 0)
      r.crop(Magick::Geometry(r.columns(), r.rows()));
  } catch (Magick::Exception &e) {
  }

  // Anchor: plain full decode through Magick::Image::read(const Blob&),
  // the same path the reference harness takes.
  try {
    Magick::Image image;
    image.read(blob);
    uint16_t w = static_cast<uint16_t>(Data[0] | (Data[1] << 8));
    uint16_t h = static_cast<uint16_t>(Data[2] | (Data[3] << 8));
    image.crop(Magick::Geometry(w, h));
  } catch (Magick::Exception &e) {
    return 0;
  }
  return 0;
}