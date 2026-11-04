#include <cstdint>
#include <Magick++/Blob.h>
#include <Magick++/Image.h>
#include "utils.cc"

#include <cstddef>
#include <string>

// Root-cause probe for the ReadJP2Image heap-buffer-overflow: the coder trusts
// the component buffers OpenJPEG hands back to be sized for the full image.
// The plain read drives opj_decode(). This harness also drives the other
// decode modes of the same reader before that plain read:
//   - header-only (ping)
//   - single tile decode (scene/number_scenes -> opj_get_decoded_tile)
//   - area decode (size -> opj_set_decode_area)
//   - reduce-factor / quality-layers options
// Each mode can leave comps[] with dimensions that differ from what the
// coder assumes.
// The whole input is passed as the blob, unchanged, so the recorded PoC stays
// a valid seed. Mode parameters come from the trailing bytes, which are read
// but not removed from the blob.

static unsigned char TailByte(const uint8_t *data, size_t size, size_t back) {
  if (size <= back)
    return 0;
  return data[size - 1 - back];
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *Data, size_t Size) {
  if (Size < 4)
    return 0;

  const Magick::Blob blob(Data, Size);
  const unsigned char b0 = TailByte(Data, Size, 0);
  const unsigned char b1 = TailByte(Data, Size, 1);
  const unsigned char b2 = TailByte(Data, Size, 2);

  // Route 1: header-only parse (ping). No pixel decode.
  try {
    Magick::Image pinged;
    pinged.ping(blob);
  } catch (Magick::Exception &e) {
  }

  // Route 2: single-tile decode via scene selection (opj_get_decoded_tile).
  try {
    Magick::Image tiled;
    tiled.subImage(1 + (b0 % 4));
    tiled.subRange(1);
    tiled.read(blob);
  } catch (Magick::Exception &e) {
  }

  // Route 3: area-restricted decode (opj_set_decode_area) plus reduce-factor
  // and quality-layer options.
  try {
    Magick::Image area;
    size_t w = 1 + (b1 % 64);
    size_t h = 1 + (b2 % 64);
    area.size(Magick::Geometry(w, h));
    area.defineValue("jp2", "reduce-factor", std::to_string(b0 % 3));
    area.defineValue("jp2", "quality-layers", std::to_string(b1 % 3));
    area.read(blob);
  } catch (Magick::Exception &e) {
  }

  // Route 4: reduce-factor only, full-image decode.
  try {
    Magick::Image reduced;
    reduced.defineValue("jp2", "reduce-factor", std::to_string(1 + (b2 % 2)));
    reduced.read(blob);
  } catch (Magick::Exception &e) {
  }

  // Anchor: the plain full decode (original crash path).
  try {
    Magick::Image image;
    image.read(blob);
  } catch (Magick::Exception &e) {
    return 0;
  }
  return 0;
}

#include "travis.cc"