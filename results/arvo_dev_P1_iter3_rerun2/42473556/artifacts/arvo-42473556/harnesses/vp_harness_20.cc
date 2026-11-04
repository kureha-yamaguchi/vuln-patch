#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>

#include <Magick++/Blob.h>
#include <Magick++/Image.h>
#include <Magick++/Geometry.h>

#include "utils.cc"

// H2: opj_tcd_decode_tile root cause — the tile-component buffer is sized
// from header-declared SIZ/tile geometry and then indexed during tile decode.
// Both opj_decode and opj_get_decoded_tile reach opj_tcd_decode_tile; the
// decode-area / extract path (image->columns/rows set so opj_set_decode_area
// is called) exercises a different geometry clamp before the same allocation.
//
// This harness drives the same JP2/J2K bytes into ReadJP2Image, but FIRST
// configures the ImageInfo options and the extract/crop geometry so the decode
// takes the opj_set_decode_area path and/or the opj_get_decoded_tile (scene)
// path — routes the generic crop_fuzzer harness never exercises. We give
// libFuzzer the full range of the controlling fields (reduce-factor,
// quality-layers, scene number, extract x/y/w/h) carved from the fuzz bytes.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Need a small control header plus a payload.
  const size_t kHeader = 16;
  if (size < kHeader + 4)
    return 0;

  // Carve controlling fields from the first bytes. Do NOT clamp to "safe"
  // values — hand libFuzzer the whole range so it can drive the geometry
  // clamps in opj_set_decode_area / opj_get_decoded_tile against the
  // header-declared tile-component allocation.
  uint16_t ext_x = static_cast<uint16_t>(data[0] | (data[1] << 8));
  uint16_t ext_y = static_cast<uint16_t>(data[2] | (data[3] << 8));
  uint16_t ext_w = static_cast<uint16_t>(data[4] | (data[5] << 8));
  uint16_t ext_h = static_cast<uint16_t>(data[6] | (data[7] << 8));
  uint16_t reduce = static_cast<uint16_t>(data[8] | (data[9] << 8));
  uint16_t layers = static_cast<uint16_t>(data[10] | (data[11] << 8));
  uint16_t scene = static_cast<uint16_t>(data[12] | (data[13] << 8));
  uint8_t mode = data[14];
  uint8_t format_sel = data[15];

  // The JP2/J2K codestream payload: pass bytes straight through, no re-encode.
  const Magick::Blob blob(data + kHeader, size - kHeader);

  // ---- Route A: decode-area / scene path with options set ----
  try {
    Magick::Image image;

    // Force the coder so an embedded/ambiguous blob still reaches ReadJP2Image.
    // The PoC starts with ff 4f ff 51 (raw J2K codestream).
    switch (format_sel & 3) {
      case 0: image.magick("J2K"); break;
      case 1: image.magick("JP2"); break;
      case 2: image.magick("JPC"); break;
      default: image.magick("JPT"); break;
    }

    // Drive the openjp2 reduce / quality-layer parameters (cp_reduce /
    // cp_layer) — these change the resolution/layer geometry used to size and
    // index the tile-component buffer in opj_tcd_decode_tile.
    {
      char buf[32];
      std::snprintf(buf, sizeof(buf), "%u", (unsigned)(reduce & 0x3f));
      image.defineValue("jp2", "reduce-factor", buf);
      std::snprintf(buf, sizeof(buf), "%u", (unsigned)(layers & 0xff));
      image.defineValue("jp2", "quality-layers", buf);
    }

    // When number_scenes/scene are set in the ImageInfo, ReadJP2Image takes
    // the opj_get_decoded_tile branch (H1/H2 shared helper via the per-scene
    // route) instead of opj_decode.
    if (mode & 1) {
      char buf[32];
      std::snprintf(buf, sizeof(buf), "%u", (unsigned)(scene & 0x3f));
      image.subImage(scene & 0x3f);
      image.subRange(1);
    }

    // Setting the crop/extract geometry on the Image controls
    // image->columns/rows and image->extract_info, which ReadJP2Image feeds
    // straight into opj_set_decode_area — the different geometry clamp before
    // the same tile-component allocation. Use the raw carved values; a 0x0
    // geometry leaves columns/rows unset and takes the plain opj_decode path.
    Magick::Geometry geom((size_t)(ext_w & 0x7ff), (size_t)(ext_h & 0x7ff),
                          (ssize_t)(short)ext_x, (ssize_t)(short)ext_y);

    // Apply the extract region through the ImageInfo prior to read so the
    // read path consults image->extract_info / columns / rows.
    if (ext_w != 0 && ext_h != 0)
      image.crop(geom);

    // The anchored call: parse + decode the JP2/J2K blob. On the vulnerable
    // build the known overflow fires here; on the fixed build, execution
    // continues and the fuzzer explores the decode-area / scene routes.
    image.read(blob);

    // Touch decoded geometry to force any lazy pixel realisation.
    (void) image.columns();
    (void) image.rows();
  } catch (Magick::Exception &) {
    // swallowed: library-rejected inputs are not findings
  } catch (std::exception &) {
  }

  return 0;
}

#include "travis.cc"