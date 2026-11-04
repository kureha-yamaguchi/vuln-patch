#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <Magick++/Blob.h>
#include <Magick++/Image.h>

#include "utils.cc"

// H1 route: drive the JP2/J2K codestream into ReadJP2Image via the
// opj_get_decoded_tile branch (scene/subimage selection), using the
// Magick++ public API through Image::subImage()/subRange() + read(Blob).
//
// No accepted harness uses Image::subImage()/subRange(), Image::ping(),
// Image::magick(), or the scene-selection path through
// image_info->number_scenes/scene -> opj_get_decoded_tile. That branch
// produces a tile-sized per-component buffer whose geometry differs from
// the columns/rows used by the pixel-copy loop, so the same
// comps[i].data index arithmetic overflows via a distinct decode entry.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Need a few header bytes to carve the scene selector, then the rest is
  // the raw codestream handed verbatim to the library (PoC-compatible when
  // the first bytes are consumed as the scene index).
  if (size < 4)
    return 0;

  // Carve the subimage / scene selector from the fuzz bytes. Give the fuzzer
  // the full 16-bit range; do NOT clamp to a "safe" tile index -- an
  // out-of-geometry scene is exactly what drives opj_get_decoded_tile to
  // produce a mismatched buffer.
  uint16_t scene_sel =
      (uint16_t)(data[0] | ((uint16_t)data[1] << 8));

  // The remaining bytes are the JP2/J2K codestream, passed verbatim.
  const uint8_t *codestream = data + 2;
  size_t codestream_len = size - 2;
  if (codestream_len == 0)
    return 0;

  const Magick::Blob blob(static_cast<const void *>(codestream),
                          codestream_len);

  // First pass: force the scene/number-scenes selection so ReadJP2Image
  // takes the opj_get_decoded_tile branch instead of opj_decode.
  try {
    Magick::Image image;
    // Hint the codec so a bare codestream is routed to the J2K coder.
    image.magick("J2K");
    // Select a subimage: this populates image_info->scene / number_scenes,
    // which ReadJP2Image reads to choose opj_get_decoded_tile.
    image.subImage(scene_sel);
    image.subRange(1);
    image.read(blob);
  } catch (Magick::Exception &) {
    // swallow -- rejected inputs must not count as false positives.
  } catch (std::exception &) {
  }

  // Second pass along a different mode: ping-only read of the same bytes as
  // a plain JP2 (no scene selection). This exercises the image->ping branch
  // in ReadJP2Image, a route the accepted set does not drive. On the fixed
  // build, where the primary crash is gone, this keeps running and lets the
  // fuzzer explore header parsing further.
  try {
    Magick::Image image2;
    image2.magick("JP2");
    image2.ping(blob);
  } catch (Magick::Exception &) {
  } catch (std::exception &) {
  }

  return 0;
}

#include "travis.cc"