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

// Route H1: Magick++ Image::ping(Blob) / Image::read(Blob) -> BlobToImage ->
// ReadImage -> ReadJP2Image.
// The PoC is a raw J2K codestream (ff 4f ff 51 ...), so the whole (data,size)
// is handed to the blob unmodified. Option knobs are read from trailing bytes
// without stripping them, so the codestream stays intact.

static void TryPing(const Magick::Blob &blob) {
  try {
    Magick::Image img;
    img.quiet(true);
    img.ping(blob);  // header-only path through ReadJP2Image (image->ping set)
  } catch (Magick::Exception &) {
  } catch (std::exception &) {
  }
}

static void TryReadPlain(const Magick::Blob &blob) {
  try {
    Magick::Image img;
    img.read(blob);  // full opj_decode path
  } catch (Magick::Exception &) {
  } catch (std::exception &) {
  }
}

static void TryReadReduced(const Magick::Blob &blob, int reduce, int layers) {
  try {
    Magick::Image img;
    img.quiet(true);
    img.magick("J2K");
    img.defineValue("jp2", "reduce-factor", std::to_string(reduce));
    img.defineValue("jp2", "quality-layers", std::to_string(layers));
    img.read(blob);  // cp_reduce / cp_layer scaling of tile-component extents
  } catch (Magick::Exception &) {
  } catch (std::exception &) {
  }
}

static void TryReadTile(const Magick::Blob &blob, size_t tile) {
  try {
    Magick::Image img;
    img.quiet(true);
    img.magick("J2K");
    // number_scenes != 0 && scene != 0 -> opj_get_decoded_tile(scene-1)
    img.subImage(tile + 1);
    img.subRange(1);
    img.read(blob);
  } catch (Magick::Exception &) {
  } catch (std::exception &) {
  }
}

static void TryReadArea(const Magick::Blob &blob, size_t w, size_t h) {
  if (w == 0 || h == 0)
    return;
  try {
    Magick::Image img;
    img.quiet(true);
    // image->columns/rows != 0 -> opj_set_decode_area
    img.read(blob, Magick::Geometry(w, h));
  } catch (Magick::Exception &) {
  } catch (std::exception &) {
  }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size < 4)
    return 0;

  const Magick::Blob blob(data, size);

  // New route first: header-only parse of the same bytes.
  TryPing(blob);

  // Anchor: same bytes -> API mapping as the recorded PoC (full decode).
  TryReadPlain(blob);

  // Knobs carved from trailing bytes (not removed from the codestream).
  const uint8_t k0 = data[size - 1];
  const uint8_t k1 = data[size - 2];
  const uint8_t k2 = data[size - 3];
  const uint8_t k3 = data[size - 4];

  // Full-range reduce factor / layer count (signed byte, not clamped).
  int reduce = static_cast<int>(static_cast<int8_t>(k1));
  int layers = static_cast<int>(static_cast<int8_t>(k2));

  switch (k0 & 0x3) {
    case 0:
      TryReadReduced(blob, reduce, layers);
      break;
    case 1:
      TryReadTile(blob, static_cast<size_t>(k1) | (static_cast<size_t>(k2) << 8));
      break;
    case 2:
      TryReadArea(blob, static_cast<size_t>(k1) + 1,
                  static_cast<size_t>(k3) + 1);
      break;
    default:
      TryReadReduced(blob, reduce, layers);
      TryReadTile(blob, static_cast<size_t>(k3));
      break;
  }
  return 0;
}