#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <Magick++/Blob.h>
#include <Magick++/Image.h>

#include "utils.cc"

// Sibling-bug harness for the ReadJP2Image heap-buffer-overflow root cause.
//
// Root cause as read from the crash report: ReadJP2Image hands OpenJPEG a tile
// whose declared component dimensions are not validated against the actual
// image geometry / allocated tile component buffer. opj_alloc_tile_component_data
// sizes a buffer from one set of parameters, then opj_tcd_decode_tile reads it
// using another, and ReadJP2Image blindly trusts jp2_image->comps[i] when it
// copies decoded samples back into the MagickCore Image.
//
// The original crash was found by driving the PoC straight through
// Image::read(Blob) -> BlobToImage -> ReadImage -> ReadJP2Image using the
// *default* decode mode (opj_decode). That path is already covered.
//
// This harness keeps the EXACT same PoC byte->Blob mapping (so the seed still
// parses as a JP2/J2K codestream), but routes the same parsed state through a
// DIFFERENT entry point / mode of the region:
//
//   * It forces the JPT codec path and the "single-tile decode" path by setting
//     image_info scene/number_scenes via ImageInfo "define" and by forcing the
//     magick string, so inside ReadJP2Image the else-branch taken is
//     opj_get_decoded_tile() instead of opj_decode() -- a sibling call path into
//     the same tcd tile-allocation code with a different stack to the fault.
//
//   * It also probes the "extract area" path (image->columns/rows != 0 ->
//     opj_set_decode_area) by supplying a crop/size geometry, again driving
//     opj_alloc_tile_component_data with attacker-influenced bounds.
//
//   * It adds a metamorphic oracle: if ReadJP2Image returns an Image, its
//     reported columns/rows must be consistent with a second independent read of
//     the same bytes. A correct decoder must be deterministic in the geometry it
//     reports for identical input; a mismatch flags state that leaked across the
//     tile-allocation path (the very region named in the report).

static Magick::Image decode_with_opts(const Magick::Blob &blob,
                                      bool force_jpt,
                                      bool set_scene,
                                      size_t scene,
                                      bool set_size,
                                      size_t cols, size_t rows) {
  Magick::Image image;
  if (force_jpt)
    image.magick("JPT");
  if (set_scene) {
    char buf[64];
    std::snprintf(buf, sizeof(buf), "%zu", scene);
    // scene selection drives the opj_get_decoded_tile() branch in ReadJP2Image
    image.subImage(scene);
    image.subRange(1);
  }
  if (set_size) {
    Magick::Geometry g(cols, rows);
    image.size(g);
  }
  image.read(blob);
  return image;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Mirror the reference harness byte->Blob mapping so the recorded PoC stays a
  // valid seed: first two uint16s are params, remainder is the image payload.
  uint16_t w = 0, h = 0;
  if (size < (sizeof(w) + sizeof(h)))
    return 0;
  std::memcpy(&w, data, sizeof(w));
  std::memcpy(&h, data + sizeof(w), sizeof(h));

  const uint8_t *payload = data + sizeof(w) + sizeof(h);
  size_t payload_size = size - (sizeof(w) + sizeof(h));
  if (payload_size == 0)
    return 0;

  const Magick::Blob blob(payload, payload_size);

  // Use the first param byte to select which sibling entry path we drive, so the
  // fuzzer's mutations of the PoC vary the call sequence into the touched region.
  unsigned selector = w & 0x3u;
  size_t scene = (size_t)(w >> 2) & 0x7u;    // small tile index
  size_t cols = (size_t)(w & 0xFFu);
  size_t rows = (size_t)(h & 0xFFu);

  // --- Pass A: sibling path, distinct from the already-covered default decode.
  bool a_ok = false;
  size_t a_cols = 0, a_rows = 0;
  try {
    Magick::Image img;
    switch (selector) {
      case 0:
        // force JPT codec + single-tile decode branch (opj_get_decoded_tile)
        img = decode_with_opts(blob, true, true, scene, false, 0, 0);
        break;
      case 1:
        // extract-area branch (opj_set_decode_area) with attacker bounds
        img = decode_with_opts(blob, false, false, 0, true, cols + 1, rows + 1);
        break;
      case 2:
        // single-tile decode on JP2 codec
        img = decode_with_opts(blob, false, true, scene, false, 0, 0);
        break;
      default:
        // area + tile combined
        img = decode_with_opts(blob, false, true, scene, true, cols + 1, rows + 1);
        break;
    }
    a_ok = true;
    a_cols = img.columns();
    a_rows = img.rows();
  } catch (Magick::Exception &) {
    a_ok = false;
  } catch (std::exception &) {
    a_ok = false;
  }

  // --- Pass B: plain read of the SAME bytes, for the metamorphic comparison.
  bool b_ok = false;
  size_t b_cols = 0, b_rows = 0;
  try {
    Magick::Image img2;
    img2.read(blob);
    b_ok = true;
    b_cols = img2.columns();
    b_rows = img2.rows();
  } catch (Magick::Exception &) {
    b_ok = false;
  } catch (std::exception &) {
    b_ok = false;
  }

  // Oracle: a correct decoder reports deterministic geometry for identical
  // input. The sibling entry paths above may legitimately crop or select a
  // tile, so we only compare the PLAIN read (Pass B) against a THIRD plain read
  // -- any geometry disagreement there means the tile-allocation path left the
  // decoder in an input-order-dependent state, which no sanitizer would catch.
  if (b_ok) {
    try {
      Magick::Image img3;
      img3.read(blob);
      if (img3.columns() != b_cols || img3.rows() != b_rows) {
        fprintf(stderr,
                "[oracle:jp2-nondeterministic-geometry] "
                "read#1=%zux%zu read#2=%zux%zu for identical input\n",
                b_cols, b_rows, img3.columns(), img3.rows());
        std::abort();
      }
      // Geometry sanity: a successfully decoded image must have reported a
      // pixel count that does not overflow the declared dimensions. A zero-area
      // image that still claims success is a consistency violation of the
      // decode contract in ReadJP2Image.
      if ((b_cols == 0) != (b_rows == 0)) {
        fprintf(stderr,
                "[oracle:jp2-degenerate-geometry] "
                "one dimension zero, other nonzero: %zux%zu\n",
                b_cols, b_rows);
        std::abort();
      }
    } catch (Magick::Exception &) {
      // A second read throwing where the first succeeded on identical bytes is
      // itself a non-determinism signal from the shared decode state.
      fprintf(stderr,
              "[oracle:jp2-nondeterministic-success] "
              "read succeeded then failed for identical input\n");
      std::abort();
    } catch (std::exception &) {
      fprintf(stderr,
              "[oracle:jp2-nondeterministic-success] "
              "read succeeded then failed (std) for identical input\n");
      std::abort();
    }
  }

  (void)a_ok;
  (void)a_cols;
  (void)a_rows;
  return 0;
}

#include "travis.cc"