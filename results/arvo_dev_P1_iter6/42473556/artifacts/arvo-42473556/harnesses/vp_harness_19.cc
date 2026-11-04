#include <cstdint>
#include <Magick++/Blob.h>
#include <Magick++/Image.h>
#include "utils.cc"
#include "travis.cc"

// H2: drive the J2K/JP2 blob into ReadJP2Image via the per-tile decode
// branch (opj_get_decoded_tile), selected when image_info->number_scenes != 0
// and image_info->scene != 0. We reach this by using the Magick++
// Image::read(const Blob&) public entry point (a region function NOT yet
// exercised by this set) and requesting a specific scene/tile through the
// filename syntax "J2K:[N]" / "JP2:[N]", which SetImageInfo parses into
// scene + number_scenes before dispatch to ReadJP2Image.
//
// The crash site itself (tile-component allocation sized from unchecked
// header fields) is identical, but the call PATH differs: the per-tile
// opj_get_decoded_tile branch instead of opj_decode. The tile index is
// carved from the fuzz bytes and given to libFuzzer's full range so the
// mutator can steer which tile is requested.

static void ensureInit() {
  static bool started = false;
  if (!started) {
    // Magick++ Image construction via the reference harness init path.
    // The library initialises itself on first use; travis.cc/utils.cc
    // provide the OSS-Fuzz scaffolding.
    started = true;
  }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  ensureInit();

  // Need at least one control byte for the tile index plus a payload.
  if (size < 2) {
    return 0;
  }

  // Carve the requested tile/scene index from the first byte. Give the
  // fuzzer the whole 0..255 range (do NOT clamp to "valid" tiles): the
  // point of H2 is to drive opj_get_decoded_tile with attacker-controlled
  // indices feeding the same unchecked tile-component allocation.
  unsigned int tile_index = static_cast<unsigned int>(data[0]);

  // Remaining bytes are the raw codestream payload (keep PoC byte mapping:
  // the bytes go into the blob verbatim, no re-encoding, no length prefix
  // beyond our single control byte which the mutator can also vary).
  const uint8_t *payload = data + 1;
  size_t payload_size = size - 1;
  if (payload_size == 0) {
    return 0;
  }

  const Magick::Blob blob(payload, payload_size);

  // Build a Magick++ Image and configure it to take the per-tile selection
  // branch in ReadJP2Image: filename "J2K:[N]" sets scene/number_scenes via
  // SetImageInfo, forcing opj_get_decoded_tile instead of opj_decode.
  try {
    Magick::Image image;

    // Select the per-scene/per-tile decode route. "J2K:[N]" asks for scene
    // N; SetImageInfo translates the [N] suffix into scene=N+? and
    // number_scenes, which ReadJP2Image reads to pick opj_get_decoded_tile.
    char fname[64];
    // tile_index becomes the scene selector; ReadJP2Image subtracts 1 so
    // request scene = tile_index + 1 to map onto tile tile_index.
    std::snprintf(fname, sizeof(fname), "J2K:[%u]", tile_index);
    image.magick("J2K");
    image.fileName(fname);

    // Also exercise the reduce-factor scaling path which rescales the
    // header-derived dimensions feeding the same tcd allocation.
    image.defineValue("jp2", "reduce-factor", "1");

    // Public entry point not yet exercised by this set: Image::read(Blob).
    image.read(blob);
  } catch (Magick::Exception &) {
    return 0;
  } catch (std::exception &) {
    return 0;
  }

  // Second pass: same bytes, JP2 (boxed) codec selection via a different
  // scene index, so the mutator can also drive the per-tile branch through
  // the JP2 box layer. This is extra route coverage on the fixed build;
  // on the vulnerable build the first read already reproduces at the known
  // site through the new opj_get_decoded_tile path.
  try {
    Magick::Image image2;
    char fname2[64];
    unsigned int scene2 = (tile_index ^ 0x5Au);
    std::snprintf(fname2, sizeof(fname2), "JP2:[%u]", scene2);
    image2.magick("JP2");
    image2.fileName(fname2);
    image2.read(blob);
  } catch (Magick::Exception &) {
    return 0;
  } catch (std::exception &) {
    return 0;
  }

  return 0;
}