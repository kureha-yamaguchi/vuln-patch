#include <cstdint>
#include <Magick++/Blob.h>
#include <Magick++/Image.h>
#include "utils.cc"

// H1 route: drive the SAME jp2/j2k codestream into ReadJP2Image through the
// scene/number-scenes subimage branch (opj_get_decoded_tile), a DIFFERENT
// decode entry than the PoC's opj_decode path. We open this route via the
// public Magick++ member functions subImage()/subRange() (which set
// image_info->scene / number_scenes) and read(Blob) -- entry points no
// accepted harness in this set calls. We also exercise a metamorphic oracle:
// the tile-decode geometry must not disagree with a plain decode of the same
// bytes for any correct implementation.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Carve a scene selector from the first bytes; give the fuzzer the whole
  // range (do NOT clamp to "safe" values) so the tile index can violate the
  // per-component buffer geometry assumption.
  if (size < 3)
    return 0;

  const unsigned int scene = static_cast<unsigned int>(data[0]) |
                             (static_cast<unsigned int>(data[1]) << 8);

  // Remainder is the raw codestream payload, passed verbatim (same bytes->blob
  // mapping the reference harness and the PoC use -- no re-encoding).
  const uint8_t *payload = data + 2;
  const size_t payload_len = size - 2;

  const Magick::Blob blob(payload, payload_len);

  // --- NEW ROUTE: tile-decode branch via scene selection ---
  // Setting subImage()/subRange() on the Image's ImageInfo makes
  // image_info->scene and image_info->number_scenes non-zero, so ReadJP2Image
  // takes the opj_get_decoded_tile() branch instead of opj_decode(). The
  // columns/rows-based pixel index arithmetic then runs against a tile-sized
  // per-component buffer -- the same root cause through a different entry.
  Magick::Image tile_image;
  try {
    tile_image.magick("J2K");          // force the JPEG2000 codestream coder
    tile_image.subImage(scene);        // -> image_info->scene
    tile_image.subRange(1);            // -> image_info->number_scenes
    tile_image.read(blob);             // drives ReadJP2Image via tile branch
  } catch (Magick::Exception &) {
    // library rejected it; fall through to the comparison attempt below
  } catch (std::exception &) {
    return 0;
  }

  // --- Metamorphic oracle ---
  // Decode the SAME bytes along the ordinary (non-scene) path. For any correct
  // implementation, selecting tile 0 of a single-tile image must yield the
  // same pixel geometry as the plain decode of the whole image. A disagreement
  // (that is not merely one path throwing) is evidence the fix suppressed the
  // symptom on one entry but not the other.
  if (scene <= 1) {
    bool tile_ok = false;
    size_t tile_cols = 0, tile_rows = 0;
    try {
      tile_ok = (tile_image.columns() != 0 && tile_image.rows() != 0);
      tile_cols = tile_image.columns();
      tile_rows = tile_image.rows();
    } catch (...) {
      tile_ok = false;
    }

    Magick::Image plain_image;
    bool plain_ok = false;
    size_t plain_cols = 0, plain_rows = 0;
    try {
      plain_image.magick("J2K");
      plain_image.read(blob);          // plain opj_decode path
      plain_ok = (plain_image.columns() != 0 && plain_image.rows() != 0);
      plain_cols = plain_image.columns();
      plain_rows = plain_image.rows();
    } catch (Magick::Exception &) {
      plain_ok = false;
    } catch (std::exception &) {
      plain_ok = false;
    }

    if (tile_ok && plain_ok) {
      if (tile_cols != plain_cols || tile_rows != plain_rows) {
        fprintf(stderr,
                "[oracle:jp2-tile-geometry] tile=%zux%zu plain=%zux%zu\n",
                tile_cols, tile_rows, plain_cols, plain_rows);
        std::abort();
      }
    }
  }

  return 0;
}

#include "travis.cc"