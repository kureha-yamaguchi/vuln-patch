#include <cstdint>

#include <Magick++/Blob.h>
#include <Magick++/Image.h>

#include "utils.cc"

// H3/H1/H2: reach ReadJP2Image via Magick::Image::read(const Blob&) --
// BlobToImage -> ReadImage -> ReadJP2Image -- but drive the image through the
// C++ Magick++ setters that force the JP2 magick and populate the decode-area /
// tile-decode state (extract geometry, subImage/subRange = number_scenes/scene).
// Those setters push ReadJP2Image down the opj_set_decode_area and
// opj_get_decoded_tile branches that the plain anchor read never exercises --
// the SAME comps[i].data index arithmetic reached through a different decode
// entry point.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Carve a small control header from the fuzz input, leave the rest as the
  // raw J2K/JP2 codestream so the seeded PoC flows in essentially unchanged.
  if (size < 10) {
    return 0;
  }

  // Control bytes (do NOT clamp to "safe" values -- let the fuzzer drive the
  // decode-area and tile-selection geometry that collides with the coder's
  // columns/rows index arithmetic).
  const uint8_t  mode       = data[0];
  const uint16_t ctrl_w     = static_cast<uint16_t>(data[1] | (data[2] << 8));
  const uint16_t ctrl_h     = static_cast<uint16_t>(data[3] | (data[4] << 8));
  const uint16_t ctrl_x     = static_cast<uint16_t>(data[5] | (data[6] << 8));
  const uint16_t ctrl_y     = static_cast<uint16_t>(data[7] | (data[8] << 8));
  const uint8_t  scene_sel  = data[9];

  // The remaining bytes are the codestream payload. The recorded PoC begins
  // with ff 4f ff 51 ... (SOC + SIZ), so feed it verbatim as the blob body.
  const uint8_t *payload = data + 10;
  const size_t   payload_size = size - 10;
  if (payload_size == 0) {
    return 0;
  }

  const Magick::Blob blob(payload, payload_size);

  try {
    Magick::Image image;

    // Force the JP2/J2K dialect so SetImageInfo routes BlobToImage ->
    // ReadImage -> ReadJP2Image regardless of whether magic sniffing succeeds.
    // Alternate between J2K (raw codestream) and JP2 (boxed) so the fuzzer can
    // pick the create_decompress branch via IsJ2K().
    if ((mode & 0x01) != 0) {
      image.magick("J2K");
    } else {
      image.magick("JP2");
    }

    // Branch A: set an extract region + explicit size. In ReadJP2Image this
    // makes image->columns/image->rows non-zero, which takes the
    // opj_set_decode_area() path -- the per-component buffer dimensions then
    // diverge from the columns/rows used by the pixel copy loop (H2).
    if ((mode & 0x02) != 0) {
      // Geometry fields come straight from fuzz bytes; no safe-value clamping.
      Magick::Geometry extract(ctrl_w, ctrl_h, ctrl_x, ctrl_y);
      image.size(extract);
    }

    // Branch B: select a tile/scene. Magick++ subImage/subRange populate
    // ImageInfo->scene / number_scenes, which makes ReadJP2Image take the
    // opj_get_decoded_tile() branch instead of opj_decode() -- a distinct
    // decode entry that builds a tile-sized component buffer while the pixel
    // copy still divides full columns/rows by dx/dy (H1).
    if ((mode & 0x04) != 0) {
      image.subImage(static_cast<size_t>(scene_sel));
      image.subRange(1);
    }

    // The anchored call: read the (possibly PoC) codestream through the
    // Magick++ Image::read(const Blob&) entry point -- the crash-frame route
    // not yet exercised by any accepted harness.
    image.read(blob);

    // If decode somehow succeeded without crashing, poke the pixel cache so a
    // geometry/buffer mismatch that merely produced a wrong-sized image still
    // gets touched through the authentic-pixel path.
    (void) image.columns();
    (void) image.rows();
  } catch (Magick::Exception &) {
    return 0;
  } catch (std::exception &) {
    return 0;
  }

  return 0;
}

#include "travis.cc"