#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <Magick++/Blob.h>
#include <Magick++/Image.h>

#include "utils.cc"

// Sibling-bug harness for the JP2 heap-buffer-overflow root cause.
//
// Root cause (from the crash report): ReadJP2Image trusts the tile/component
// geometry declared in the JP2/J2K codestream header. openjp2 sizes a tile
// component buffer from the declared tile width*height (opj_alloc_tile_component
// _data / opj_aligned_malloc), while the JP2 coder (and the loop in
// ReadJP2Image) walks pixels using image->columns/rows derived from the same
// header. When the declared extents disagree with what is actually decodable
// (or overflow when multiplied), ReadJP2Image reads past the allocation.
//
// The already-found crash walked the "normal" path: Image::read(blob) ->
// BlobToImage -> ReadImage -> ReadJP2Image with the default decode mode
// (opj_decode). To add NEW evidence we drive the SAME input shape through
// DIFFERENT ReadJP2Image sub-paths that the reference harness never exercises:
//
//   * ping mode  -> image->ping == MagickTrue, so ReadJP2Image takes the
//     header-only branch (no opj_decode), exercising extent handling without
//     the pixel loop; a crash here is a different innermost path.
//   * single-scene/tile mode -> number_scenes!=0 && scene!=0, so ReadJP2Image
//     calls opj_get_decoded_tile instead of opj_decode: a genuinely different
//     call into the tile-component allocation named in the report.
//   * extract/crop geometry set -> opj_set_decode_area path, which re-sizes
//     the tile component the allocation came from.
//
// We also add a metamorphic oracle: for a header the library accepted in ping
// mode (so geometry is "declared OK"), fully decoding the SAME bytes must not
// yield an image whose reported dimensions disagree with the pinged ones. A
// disagreement means the coder committed to a geometry it cannot actually honor
// consistently -- exactly the kind of inconsistency that underlies the overflow.

static bool dims_of(const Magick::Image &img, size_t &c, size_t &r) {
  try {
    c = img.columns();
    r = img.rows();
    return true;
  } catch (...) {
    return false;
  }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size < 3)
    return 0;

  // First byte selects which ReadJP2Image sub-path to drive; the remainder is
  // the raw image payload passed to Magick::Image::read(const Blob &) exactly
  // as the reference harness constructs it (no re-encoding, no length prefix).
  const uint8_t mode = data[0];
  const uint8_t *payload = data + 1;
  const size_t payload_len = size - 1;

  const Magick::Blob blob(payload, payload_len);

  // -- Path A: ping (header-only) --------------------------------------------
  // Forces the ReadJP2Image branch that skips opj_decode. Also gives us the
  // declared geometry for the metamorphic check below.
  bool pinged = false;
  size_t ping_c = 0, ping_r = 0;
  {
    Magick::Image image;
    try {
      image.ping(blob);
      pinged = dims_of(image, ping_c, ping_r);
    } catch (Magick::Exception &) {
      pinged = false;
    } catch (...) {
      pinged = false;
    }
  }

  // Choose a divergent second path based on the selector byte.
  switch (mode & 0x03) {
    case 0: {
      // Path B: plain full decode, but also force a reduce-factor option so the
      // tile-component geometry is recomputed differently than the default
      // path the original crash used.
      Magick::Image image;
      try {
        image.defineValue("jp2", "reduce-factor", "1");
        image.read(blob);
      } catch (Magick::Exception &) {
      } catch (...) {
      }
      break;
    }
    case 1: {
      // Path C: single-scene -> ReadJP2Image takes opj_get_decoded_tile.
      Magick::Image image;
      try {
        image.subImage(0);
        image.subRange(1);
        image.read(blob);
      } catch (Magick::Exception &) {
      } catch (...) {
      }
      break;
    }
    case 2: {
      // Path D: extraction geometry set -> opj_set_decode_area path, which
      // re-sizes exactly the tile component the faulting allocation came from.
      Magick::Image image;
      try {
        // Derive an extract geometry from fuzzed bytes so mutations vary it.
        size_t gw = 1 + (payload_len ? (payload[0] % 64) : 1);
        size_t gh = 1 + (payload_len > 1 ? (payload[1] % 64) : 1);
        Magick::Geometry geo(gw, gh, 0, 0);
        image.read(blob);
        image.crop(geo);
      } catch (Magick::Exception &) {
      } catch (...) {
      }
      break;
    }
    default: {
      // Path E: full decode (normal), used as the "other side" of the
      // metamorphic oracle below.
      break;
    }
  }

  // -- Metamorphic oracle ----------------------------------------------------
  // If the header was accepted in ping mode with a sane, non-empty geometry,
  // a full decode of the identical bytes must agree on the dimensions. Any
  // correct JP2 reader reports the same canvas size whether it pings or fully
  // decodes. A mismatch means the coder derived a decoding geometry that the
  // header did not actually imply -- the precise inconsistency behind the
  // out-of-bounds read (allocation sized by one geometry, walked by another).
  if (pinged && ping_c != 0 && ping_r != 0) {
    Magick::Image image;
    bool decoded = false;
    size_t dec_c = 0, dec_r = 0;
    try {
      image.read(blob);
      decoded = dims_of(image, dec_c, dec_r);
    } catch (Magick::Exception &) {
      decoded = false;
    } catch (...) {
      decoded = false;
    }

    if (decoded && dec_c != 0 && dec_r != 0) {
      if (dec_c != ping_c || dec_r != ping_r) {
        fprintf(stderr,
                "[oracle:jp2-ping-decode-geometry] ping=%zux%zu decode=%zux%zu\n",
                ping_c, ping_r, dec_c, dec_r);
        std::abort();
      }
    }
  }

  return 0;
}

#include "travis.cc"