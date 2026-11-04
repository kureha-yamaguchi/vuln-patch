#include <cstdint>
#include <Magick++/Blob.h>
#include <Magick++/Image.h>
#include "utils.cc"
#include "travis.cc"

// H1 route, but reached through the Magick::Image::read(const Blob&) frame
// EXPLICITLY (crash-frame #3 in the original report, listed as an uncovered
// function to steer toward) and, crucially, through a DIFFERENT public entry
// combination: we force the container magick via Image::magick("J2K"/"JP2"),
// scrub any filename-based detection, and additionally exercise the
// single-tile / scene-selection decode path (opj_get_decoded_tile) by setting
// image subRange/scene options on the ImageInfo before read().  That drives the
// same trusted-SIZ-dimension allocation (opj_alloc_tile_component_data) through
// opj_get_decoded_tile instead of opj_decode on some inputs, which is a code
// branch the already-accepted BlobToImage harness does not steer into.
//
// We build the J2K/JP2 container in the harness: fixed SOC+SIZ marker prefix
// (ff 4f ff 51) so SetImageInfo routes to the JP2 coder with IsJ2K true, then
// splice fuzz bytes into the SIZ dimension / component fields and let the
// fuzzer own the remaining COD/SOT/tile stream.  The controlling dimension
// fields are carved from the fuzz bytes and handed to the library UNCLAMPED.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Need a few header bytes to carve the SIZ dimension fields + a mode byte.
  if (size < 6)
    return 0;

  // --- carve control bytes ---
  // byte[0] selects codec dialect (J2K raw vs JP2 box container magic).
  // byte[1] selects decode mode: scene/single-tile vs full decode.
  const uint8_t dialect = data[0];
  const uint8_t mode = data[1];

  // The remaining fuzz bytes form the codestream payload (after the carve).
  const uint8_t *payload = data + 2;
  const size_t payload_len = size - 2;

  // --- build the container in the harness ---
  // Emit a fixed SOC (ff 4f) + SIZ (ff 51) marker prefix so the detector sees
  // a raw J2K codestream.  After the marker we splice the fuzzer's payload,
  // which owns the SIZ body (Xsiz/Ysiz/XTsiz/YTsiz/components) and everything
  // after it.  This starts the fuzzer INSIDE the right dialect.
  //
  // Scaffold bytes: SOC marker then SIZ marker header. We do NOT fill in
  // plausible dimensions ourselves beyond the markers themselves — the fuzzer
  // (seeded with the real PoC, which already begins ff 4f ff 51 ...) owns the
  // dimension fields, so they reach the allocator unclamped.
  static const unsigned char kJ2KPrefix[4] = {0xff, 0x4f, 0xff, 0x51};

  std::string stream;
  stream.reserve(payload_len + sizeof(kJ2KPrefix));
  stream.append(reinterpret_cast<const char *>(kJ2KPrefix), sizeof(kJ2KPrefix));
  stream.append(reinterpret_cast<const char *>(payload), payload_len);

  const Magick::Blob blob(stream.data(), stream.size());

  Magick::Image image;
  try {
    // Force the coder selection explicitly on the Image object so routing does
    // not depend on filename/extension guessing — this exercises the
    // Image::magick() public entry and the Image::read(const Blob&) frame
    // directly (uncovered crash-frame #3) rather than the bare BlobToImage
    // route the accepted harness uses.
    if (dialect & 1)
      image.magick("JP2");
    else
      image.magick("J2K");

    // Steer the OpenJPEG decode into the single-tile / scene-selection branch
    // for some inputs: ReadJP2Image takes the opj_get_decoded_tile path when
    // image_info->number_scenes and image_info->scene are both non-zero.
    // Image::subImage()/subRange() set exactly those ImageInfo fields, so this
    // drives opj_get_decoded_tile -> opj_tcd_decode_tile against the same
    // trusted-dimension tile-component allocation.  This is a public option
    // path no accepted harness touches.
    if (mode & 1) {
      image.subImage(1);
      image.subRange(1);
    }

    // reduce-factor / quality-layers options influence the tile decode sizing
    // (parameters.cp_reduce / cp_layer) — nudge them from the fuzz bytes so the
    // allocate-vs-read sizing mismatch is exercised across reduce levels too.
    if (size >= 4) {
      char buf[16];
      snprintf(buf, sizeof(buf), "%u", (unsigned)(data[2] & 0x7));
      image.defineValue("jp2", "reduce-factor", buf);
      snprintf(buf, sizeof(buf), "%u", (unsigned)(data[3] & 0x7) + 1u);
      image.defineValue("jp2", "quality-layers", buf);
    }

    // Anchored call: drives the same bytes into ReadJP2Image via the
    // Magick::Image::read(const Blob&) crash frame.
    image.read(blob);

    // If decode somehow succeeded, poke the pixels so any short-buffer that
    // slipped past the decoder surfaces on access rather than silently.
    image.getConstPixels(0, 0, image.columns(), image.rows());
  } catch (Magick::Exception &) {
    return 0;
  } catch (std::exception &) {
    return 0;
  }
  return 0;
}