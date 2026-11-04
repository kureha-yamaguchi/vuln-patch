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

// H2: drive opj_tcd_decode_tile through routes other than the recorded
// plain opj_decode path:
//   - the extract/decode-area branch (image->columns/rows set -> opj_set_decode_area)
//   - the per-scene tile-decode branch (number_scenes/scene -> opj_get_decoded_tile)
//   - reduce-factor / quality-layers options (cp_reduce / cp_layer)
// All controlling fields are carved from the fuzz bytes and handed the full
// range; the JP2/J2K codestream itself is the remainder of the input, passed
// to Magick::Image::read(const Blob&) exactly as the reference harness maps it.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Need a small control header plus a codestream payload.
  // Header layout (little-endian carve):
  //   [0..1]  extract/crop width   (uint16)
  //   [2..3]  extract/crop height  (uint16)
  //   [4..5]  extract x offset     (int16)
  //   [6..7]  extract y offset     (int16)
  //   [8]     reduce-factor        (uint8)
  //   [9]     quality-layers       (uint8)
  //   [10]    mode selector        (uint8)
  //   [11]    scene index          (uint8)
  //   [12..]  JP2/J2K codestream payload (the PoC seed)
  const size_t kHdr = 12;
  if (size < kHdr + 4) {
    return 0;
  }

  uint16_t cw = (uint16_t)(data[0] | (data[1] << 8));
  uint16_t ch = (uint16_t)(data[2] | (data[3] << 8));
  int16_t  ex = (int16_t)(data[4] | (data[5] << 8));
  int16_t  ey = (int16_t)(data[6] | (data[7] << 8));
  uint8_t  reduce = data[8];
  uint8_t  layers = data[9];
  uint8_t  mode   = data[10];
  uint8_t  scene  = data[11];

  const uint8_t *payload = data + kHdr;
  size_t payload_len = size - kHdr;

  // Anchor: the codestream bytes are passed to Image::read(Blob) with no
  // re-encoding, so the recorded PoC remains a valid seed.
  const Magick::Blob blob(payload, payload_len);

  // Force JP2 / J2K interpretation so the blob is dispatched to ReadJP2Image
  // regardless of any magick-detection quirks, and so the J2K-leading PoC
  // (ff 4f ...) routes through the OpenJPEG decoder.
  // mode low bits pick which JP2-family magick is asserted and which decode
  // branch inside ReadJP2Image is exercised.
  const char *forced_magick;
  switch (mode & 0x03) {
    case 0:  forced_magick = "J2K"; break;
    case 1:  forced_magick = "JP2"; break;
    case 2:  forced_magick = "JPT"; break;
    default: forced_magick = "J2C"; break;
  }

  try {
    Magick::Image image;

    // Tell the decoder which container to use; this reaches SetImageInfo /
    // GetMagickInfo with an explicit JP2-family magick string.
    image.magick(forced_magick);

    // Route the reduce-factor / quality-layers options into
    // parameters.cp_reduce / parameters.cp_layer inside ReadJP2Image.
    // Give the full carved range (do NOT clamp to "safe" values): a large
    // reduce factor vs. the header-declared resolution levels changes the
    // tile-component geometry fed to opj_alloc_tile_component_data while the
    // index derived from the codestream stays header-declared.
    {
      char rbuf[32];
      std::snprintf(rbuf, sizeof(rbuf), "%u", (unsigned)reduce);
      image.defineValue("jp2", "reduce-factor", std::string(rbuf));
    }
    {
      char lbuf[32];
      std::snprintf(lbuf, sizeof(lbuf), "%u", (unsigned)layers);
      image.defineValue("jp2", "quality-layers", std::string(lbuf));
    }

    // Select a decode route distinct from the recorded plain-opj_decode PoC.
    const int route = (mode >> 2) & 0x03;

    if (route == 0) {
      // ROUTE A: extract/decode-area branch.
      // Setting an extract geometry makes ReadJP2Image see non-zero
      // image->columns/rows and call opj_set_decode_area with extract_info
      // coordinates, exercising a different geometry clamp before the same
      // opj_alloc_tile_component_data / opj_tcd_decode_tile allocation+index.
      // Full carved range for the extract box -> can conflict with the
      // header-declared tile allocation.
      Magick::Geometry ext((size_t)cw, (size_t)ch, (ssize_t)ex, (ssize_t)ey);
      image.extract(ext.c_str() ? std::string(ext) : std::string("1x1"));
    } else if (route == 1) {
      // ROUTE B: per-scene tile-decode branch.
      // number_scenes != 0 and scene != 0 make ReadJP2Image call
      // opj_get_decoded_tile (the H1/H2 sibling route into
      // opj_tcd_decode_tile) rather than opj_decode. Give the scene index
      // the full carved range so it can exceed the declared tile count.
      char sbuf[32];
      std::snprintf(sbuf, sizeof(sbuf), "%u", (unsigned)scene + 1u);
      image.subImage((size_t)scene + 1u);
      image.subRange(1);
    } else if (route == 2) {
      // ROUTE C: both extract and scene set, to drive the interaction of
      // opj_set_decode_area clamp with the per-scene tile buffer indexing.
      Magick::Geometry ext((size_t)cw, (size_t)ch, (ssize_t)ex, (ssize_t)ey);
      image.extract(std::string(ext));
      image.subImage((size_t)scene + 1u);
      image.subRange(1);
    }
    // route == 3 falls through to the plain decode (anchor baseline).

    // ---- the anchored decode: drives the codestream into ReadJP2Image ----
    image.read(blob);

    // If decode survived, exercise pixel access along the configured geometry,
    // which forces the decoded tile-component data to be materialised and read.
    (void)image.columns();
    (void)image.rows();

  } catch (Magick::Exception &) {
    return 0;
  } catch (std::exception &) {
    return 0;
  }

  // Second, independent attempt: re-drive the SAME codestream through a plain
  // read with an explicit JP2 magick but no extract/scene, so that on the
  // fixed build (where the known crash is gone) both the geometry-configured
  // route above and the baseline route get exercised from the same bytes.
  try {
    Magick::Image image2;
    image2.magick("JP2");
    image2.read(blob);
    (void)image2.columns();
  } catch (Magick::Exception &) {
    return 0;
  } catch (std::exception &) {
    return 0;
  }

  return 0;
}