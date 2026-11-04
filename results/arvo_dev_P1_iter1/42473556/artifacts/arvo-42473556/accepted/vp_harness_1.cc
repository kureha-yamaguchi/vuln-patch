#include <cstdint>
#include <Magick++/Blob.h>
#include <Magick++/Image.h>
#include "utils.cc"
#include "travis.cc"

#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <exception>

// Probes the ReadJP2Image path (coders/jp2.c). The original crash reads past
// a tile-component buffer that OpenJPEG allocated in opj_alloc_tile_component_data.
// ReadJP2Image assumes the decoded component data covers the full component
// geometry it iterates over. Sibling violations of that assumption may come from
// other decode modes: reduced resolution, limited quality layers, single-tile
// decode (opj_get_decoded_tile), sub-area decode (opj_set_decode_area), or ping.
//
// The whole fuzz input is used as the blob, unchanged, so the recorded J2K PoC
// (which begins with ff 4f ff 51) is detected and decoded as-is. Option choices
// are derived from the trailing byte without consuming or altering the bytes.

static void TryRead(const Magick::Blob &blob, int mode, uint8_t sel) {
  Magick::Image image;
  try {
    switch (mode) {
      case 0:
        // Anchor: identical mapping to the original target.
        image.read(blob);
        break;
      case 1: {
        // Reduced resolution / limited quality layers.
        std::string rf = std::to_string(sel & 0x3);
        std::string ql = std::to_string((sel >> 2) & 0x3);
        image.defineValue("jp2", "reduce-factor", rf);
        if (((sel >> 2) & 0x3) != 0)
          image.defineValue("jp2", "quality-layers", ql);
        image.read(blob);
        break;
      }
      case 2: {
        // Single-tile decode through opj_get_decoded_tile.
        size_t scene = 1 + ((sel >> 4) & 0x7);
        image.subImage(scene);
        image.subRange(1);
        image.read(blob);
        break;
      }
      case 3: {
        // Decode-area extraction through opj_set_decode_area.
        size_t w = 1 + (sel & 0x1f);
        size_t h = 1 + ((sel >> 3) & 0x1f);
        ssize_t x = (sel >> 5) & 0x7;
        ssize_t y = (sel >> 6) & 0x3;
        Magick::Geometry g(w, h, x, y);
        image.read(blob, g);
        break;
      }
      case 4:
        // Ping path: header only.
        image.ping(blob);
        break;
      case 5: {
        // Combination: reduce-factor plus area extraction.
        image.defineValue("jp2", "reduce-factor",
                          std::to_string((sel >> 1) & 0x1));
        Magick::Geometry g(1 + (sel & 0x0f), 1 + ((sel >> 4) & 0x0f), 0, 0);
        image.read(blob, g);
        break;
      }
      default:
        break;
    }
    // Touch the decoded pixels like the reference harness does.
    if (image.columns() > 0 && image.rows() > 0) {
      image.crop(Magick::Geometry(1 + (sel & 0x7), 1 + ((sel >> 3) & 0x7)));
    }
  } catch (Magick::Exception &) {
  } catch (std::exception &) {
  }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *Data, size_t Size) {
  if (Size < 4)
    return 0;

  const Magick::Blob blob(Data, Size);
  const uint8_t sel = Data[Size - 1] ^ static_cast<uint8_t>(Size);

  // Always run the anchor path first so the PoC behaves as recorded.
  TryRead(blob, 0, sel);

  // Then explore sibling decode modes of ReadJP2Image on the same bytes.
  TryRead(blob, 1, sel);
  TryRead(blob, 2, sel);
  TryRead(blob, 3, sel);
  TryRead(blob, 4, sel);
  TryRead(blob, 5, sel);

  return 0;
}