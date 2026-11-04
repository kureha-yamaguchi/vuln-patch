#include <cstdint>
#include <Magick++/Blob.h>
#include <Magick++/Image.h>
#include "utils.cc"
#include "travis.cc"

#include <cstddef>
#include <cstring>
#include <string>
#include <vector>

// H2: drive the JP2 reader down the per-tile branch
// (image_info->number_scenes != 0 && image_info->scene != 0 ->
//  opj_get_decoded_tile), which reaches the same tcd tile-component
// allocation as opj_decode but through a different code path.

static void ReadTileScene(const Magick::Blob &blob, size_t scene) {
  Magick::Image image;
  try {
    image.quiet(true);
    image.magick("JP2");
    image.fileName("JP2:");
    // scene != 0 and number_scenes != 0 selects opj_get_decoded_tile with
    // tile index scene-1.
    image.subImage(scene);
    image.subRange(1);
    image.read(blob);
  } catch (Magick::Exception &) {
  } catch (...) {
  }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size < 4)
    return 0;

  // Keep the bytes as-is when they already carry a J2K (SOC+SIZ) or JP2
  // signature; otherwise emit the SOC/SIZ magic so the fuzzer starts inside
  // the raw-codestream dialect with the remaining bytes as SIZ fields.
  static const uint8_t kJ2K[4] = {0xff, 0x4f, 0xff, 0x51};
  static const uint8_t kJP2[4] = {0x00, 0x00, 0x00, 0x0c};
  std::vector<uint8_t> buf;
  const uint8_t *payload = data;
  size_t payload_size = size;
  if (memcmp(data, kJ2K, 4) != 0 && memcmp(data, kJP2, 4) != 0) {
    buf.reserve(size + 4);
    buf.insert(buf.end(), kJ2K, kJ2K + 4);
    buf.insert(buf.end(), data, data + size);
    payload = buf.data();
    payload_size = buf.size();
  }

  const Magick::Blob blob(payload, payload_size);

  // Tile index selection: the full byte range of the trailing byte, so the
  // fuzzer can address tiles beyond the declared grid as well.
  size_t tile_scene = 1 + static_cast<size_t>(data[size - 1]);

  // New route first: per-tile decode of tile 0, then of the fuzzer-chosen tile.
  ReadTileScene(blob, 1);
  if (tile_scene != 1)
    ReadTileScene(blob, tile_scene);

  // Anchor: full-image decode throughthe same reader (opj_decode branch).
  {
    Magick::Image image;
    try {
      image.quiet(true);
      image.magick("JP2");
      image.read(blob);
    } catch (Magick::Exception &) {
    } catch (...) {
    }
  }

  return 0;
}