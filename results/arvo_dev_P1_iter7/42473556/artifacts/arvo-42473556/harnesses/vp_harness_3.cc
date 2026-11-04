#include <cstdint>

#include <Magick++/Blob.h>
#include <Magick++/Image.h>

#include "utils.cc"

// H3: BlobToImage — but through a NEW route that no accepted harness takes.
//
// The accepted set already reaches BlobToImage via Magick::Image::read(blob).
// To open a distinct route into the same region while anchoring the same
// bytes-to-API mapping, this harness drives the fuzzed J2K/JP2 codestream
// through the decode-area / scene-selection paths of ReadJP2Image by setting
// the ImageInfo size geometry and scene fields BEFORE the read. Those fields
// propagate into image->columns/rows/extract_info and image_info->scene, which
// select the opj_set_decode_area and opj_get_decoded_tile branches of the
// coder loop (sibling hypotheses H1/H2) — the same comps[i].data index
// arithmetic, reached along a path the opj_decode-only fix may not cover.
//
// We carve the controlling geometry fields explicitly from the fuzz bytes and
// hand libFuzzer the full range (no clamping to safe values), then force the
// JP2/J2K magick so SetImageInfo routes to ReadJP2Image regardless of how the
// mutated header parses.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Minimum header we carve our control fields from, plus a codestream body.
  // Layout of carved prefix:
  //   [0]      selector byte: chooses magick dialect + decode mode
  //   [1..2]   extract width  (uint16, little-endian)
  //   [3..4]   extract height (uint16, little-endian)
  //   [5..6]   extract x offset (uint16)
  //   [7..8]   extract y offset (uint16)
  //   [9..10]  scene number (uint16)
  //   [11..]   raw codestream payload handed to the coder as the blob
  const size_t kPrefix = 11;
  if (size < kPrefix + 8) {
    return 0;
  }

  const uint8_t selector = data[0];
  const unsigned width  = (unsigned)data[1] | ((unsigned)data[2] << 8);
  const unsigned height = (unsigned)data[3] | ((unsigned)data[4] << 8);
  const unsigned offx   = (unsigned)data[5] | ((unsigned)data[6] << 8);
  const unsigned offy   = (unsigned)data[7] | ((unsigned)data[8] << 8);
  const unsigned scene  = (unsigned)data[9] | ((unsigned)data[10] << 8);

  const uint8_t *payload = data + kPrefix;
  const size_t payload_len = size - kPrefix;

  // The actual codestream body is the mutated PoC; the fuzzer owns it.
  const Magick::Blob blob(static_cast<const void *>(payload), payload_len);

  Magick::Image image;
  try {
    // Force the dialect so SetImageInfo dispatches to ReadJP2Image even when
    // the mutated SIZ marker no longer self-detects as JP2/J2K.
    // Bit 0 of selector picks raw J2K codestream vs. JP2 container.
    if (selector & 0x01) {
      image.magick("J2K");
    } else {
      image.magick("JP2");
    }

    // NEW ROUTE a) decode-area branch: non-zero columns/rows on the ImageInfo
    // drives image->columns/rows and image->extract_info into
    // opj_set_decode_area, which resizes the per-component tile buffers while
    // the coder loop still divides full columns/rows by the subsampling
    // factors (H2). Give the fuzzer the full 16-bit range, unclamped.
    if (selector & 0x02) {
      image.size(Magick::Geometry(width, height, offx, offy));
    }

    // NEW ROUTE b) scene-selection branch: a non-zero scene makes
    // (number_scenes != 0 && scene != 0) true, taking the
    // opj_get_decoded_tile path (H1) instead of opj_decode — a tile-sized
    // component buffer indexed by the full image geometry.
    if (selector & 0x04) {
      image.scene(scene == 0 ? 1u : scene);
      image.subImage(scene == 0 ? 1u : scene);
      image.subRange(1);
    }

    // Anchored call: same bytes-to-API mapping as the reference harness
    // (raw blob, no re-encoding) into BlobToImage -> ReadImage -> ReadJP2Image.
    image.read(blob);

    // If decode somehow succeeds on the fixed build, exercise the geometry a
    // little further so mutations keep exploring past the read.
    if (image.columns() != 0 && image.rows() != 0) {
      (void) image.depth();
    }
  } catch (Magick::Exception &) {
    return 0;
  } catch (std::exception &) {
    return 0;
  }
  return 0;
}

#include "travis.cc"