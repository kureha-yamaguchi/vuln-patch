#include <cstdint>
#include <Magick++/Blob.h>
#include <Magick++/Image.h>
#include "utils.cc"

#include <cstddef>
#include <cstring>
#include <string>

// Root cause probed: opj_tcd_decode_tile allocates the tile-component buffer
// from header-declared geometry; ReadJP2Image then indexes it. We drive the
// same codestream through the decode-area (opj_set_decode_area), per-tile
// (opj_get_decoded_tile) and reduce/layer variants so that the shared
// allocation/index site sees different geometry derived from the same bytes.

static inline uint16_t rd16(const uint8_t *p) {
  return (uint16_t)(p[0] | (p[1] << 8));
}

static void TryRead(const Magick::Blob &blob, bool use_area, size_t w,
                    size_t h, ssize_t x, ssize_t y, bool use_scene,
                    size_t scene, bool use_reduce, int reduce,
                    bool use_layers, int layers) {
  Magick::Image image;
  try {
    image.quiet(true);
    if (use_reduce)
      image.defineValue("jp2", "reduce-factor", std::to_string(reduce));
    if (use_layers)
      image.defineValue("jp2", "quality-layers", std::to_string(layers));
    if (use_scene) {
      // number_scenes != 0 && scene != 0 -> opj_get_decoded_tile(scene-1)
      image.subImage(scene);
      image.subRange(1);
    }
    if (use_area) {
      // image->columns/rows non-zero -> opj_set_decode_area with extract_info
      image.size(Magick::Geometry(w, h, x, y));
    }
    image.read(blob);
  } catch (Magick::Exception &e) {
  }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *Data, size_t Size) {
  if (Size < 1)
    return 0;

  // Anchor: the whole input is the image blob, unmodified.
  const Magick::Blob blob(Data, Size);
  {
    Magick::Image image;
    try {
      image.read(blob);
    } catch (Magick::Exception &e) {
    }
  }

  if (Size < 12)
    return 0;

  // Control parameters carved from the tail (the blob itself is untouched).
  const uint8_t *t = Data + Size - 12;
  uint8_t mode = t[0];
  size_t w = rd16(t + 1);
  size_t h = rd16(t + 3);
  ssize_t x = (ssize_t)rd16(t + 5);
  ssize_t y = (ssize_t)rd16(t + 7);
  size_t scene = (size_t)t[9] + 1;          // never 0: forces tile path
  int reduce = (int)(int8_t)t[10];          // full signed range
  int layers = (int)(int8_t)t[11];

  if (w == 0) w = 1;
  if (h == 0) h = 1;

  bool use_reduce = (mode & 0x04) != 0;
  bool use_layers = (mode & 0x08) != 0;

  // Route 1: decode-area clamp before opj_decode -> opj_tcd_decode_tile.
  TryRead(blob, true, w, h, x, y, false, 0, use_reduce, reduce, use_layers,
          layers);

  // Route 2: per-tile decode via opj_get_decoded_tile.
  TryRead(blob, false, 0, 0, 0, 0, true, scene, use_reduce, reduce,
          use_layers, layers);

  // Route 3: decode area combined with per-tile decode.
  if (mode & 0x01)
    TryRead(blob, true, w, h, x, y, true, scene, use_reduce, reduce,
            use_layers, layers);

  // Route 4: reduce-factor / quality-layers alone on the full decode.
  if (mode & 0x02)
    TryRead(blob, false, 0, 0, 0, 0, false, 0, true, reduce, true, layers);

  // Route 5: first tile with tiny decode area at the far corner.
  if (mode & 0x10)
    TryRead(blob, true, 1, 1, (ssize_t)w, (ssize_t)h, (mode & 0x20) != 0, 1,
            use_reduce, reduce, use_layers, layers);

  return 0;
}

#include "travis.cc"