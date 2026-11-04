#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <Magick++/Blob.h>
#include <Magick++/Image.h>
#include <Magick++/Geometry.h>

#include "utils.cc"

// Sibling-bug probe for the JP2 heap-buffer-overflow root cause.
//
// ROOT CAUSE (from the crash report): the JP2/OpenJPEG decode path sizes a tile
// component data buffer in opj_alloc_tile_component_data() based on the tile /
// component geometry parsed out of the codestream headers, but the subsequent
// read in ReadJP2Image / opj_tcd_decode_tile walks a region derived from a
// DIFFERENT (larger) geometry assumption -> out-of-bounds READ. The mismatch
// is "the dimensions ReadJP2Image reports (image->columns/rows) do not match
// the number of samples the decoder actually produced / allocated".
//
// The already-found crash walks: Image::read(Blob) -> BlobToImage ->
// ReadImage -> ReadJP2Image, decode mode = opj_decode (ping == false).
//
// To add NEW evidence we do two different things with the SAME input shape:
//
//   1) Route the identical bytes through a DIFFERENT decode mode of the SAME
//      region. ReadJP2Image has several internal code paths selected by image
//      state: full opj_decode, ping (header only), and per-scene tile decode
//      (opj_get_decoded_tile) which is chosen when number_scenes/scene are set.
//      We set those via the ImageInfo (scene/number-scenes) and the ping flag
//      so the fuzzer explores stacks the original harness never reaches
//      (opj_get_decoded_tile instead of opj_decode) -> different innermost
//      frame for the same root cause.
//
//   2) Add an oracle that no sanitizer performs: after a *successful* decode,
//      the geometry ReadJP2Image reported (columns x rows) must be consistent
//      with the pixel region the library will actually hand back. We probe the
//      full declared extent with getConstPixels()/getConst... ; a correct
//      decoder that reports WxH must be able to produce WxH samples. If the
//      reported geometry exceeds what was decoded (the exact invariant the
//      overflow violates) the pixel accessor disagrees -> [oracle:jp2-geom].

static Magick::Image decode_once(const uint8_t *data, size_t size,
                                 int mode, unsigned scene) {
  Magick::Image image;
  // Nudge the decode mode via ImageInfo-visible settings.
  switch (mode & 3) {
    case 1:
      // ping-only path (header decode, image->ping == MagickTrue)
      image.ping(true);
      break;
    case 2:
      // per-scene tile decode path: number_scenes != 0 && scene != 0
      // (selects opj_get_decoded_tile inside ReadJP2Image)
      image.subImage(scene);
      image.subRange(1);
      break;
    case 3:
      // Force the JP2 coder explicitly so SetImageInfo magick sniffing differs.
      image.magick("JP2");
      break;
    default:
      break;
  }
  const Magick::Blob blob(static_cast<const void *>(data), size);
  image.read(blob);
  return image;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size < 4)
    return 0;

  // Carve a small control header, but keep the PAYLOAD mapping identical to the
  // reference harness: the remaining bytes are handed to Magick::Blob verbatim,
  // no length prefix, no re-encoding. The recorded PoC remains a valid seed
  // because with a zero control prefix the payload is the whole JP2 stream.
  //
  // We derive the control bytes from the TAIL so that mutations of the PoC body
  // (which the fuzzer will produce) still flow straight into the decoder while
  // occasionally flipping the decode mode.
  const uint8_t mode  = data[size - 1];
  const uint8_t scbyte = data[size - 2];
  const unsigned scene = (static_cast<unsigned>(scbyte) % 8u) + 1u;

  // Primary: drive the SAME input through a selected decode mode. The PoC (all
  // control derived from its own bytes) will hit one of these deterministically
  // and, crucially, reach opj_get_decoded_tile / ping paths the prior harness
  // never exercised.
  Magick::Image img;
  bool decoded = false;
  try {
    img = decode_once(data, size, mode, scene);
    decoded = true;
  } catch (Magick::Exception &) {
    decoded = false;
  } catch (std::exception &) {
    decoded = false;
  }

  if (decoded) {
    // ---- Oracle: declared geometry must be realisable in pixels. ----
    // This is true of ANY correct decoder: if read() reported WxH and did not
    // throw, the decoded raster must contain WxH samples. The JP2 overflow
    // stems from exactly this disagreement (allocated samples < declared
    // geometry). We do not perform the full OOB read ourselves; we ask the
    // library for its own declared extent and let a mismatch surface.
    const size_t cols = img.columns();
    const size_t rows = img.rows();

    // Only meaningful for a non-ping decode that claims real pixels.
    if (!img.ping() && cols > 0 && rows > 0) {
      // Bound the probe so we don't DoS on legitimately huge-but-valid images.
      if (cols <= 1u << 20 && rows <= 1u << 20 &&
          (cols * rows) <= (size_t)4u << 20) {
        try {
          // Reading the full declared region forces the cache to materialise
          // the geometry the coder promised. A promise it cannot keep (because
          // the tile buffer was smaller than the declared extent) is the sibling
          // of the reported overflow.
          const Magick::Quantum *px = img.getConstPixels(
              0, 0, cols, rows);
          if (px == (const Magick::Quantum *) NULL) {
            // The library claimed cols x rows but cannot hand back that region.
            fprintf(stderr,
                    "[oracle:jp2-geom] declared %zux%zu but pixel region "
                    "unavailable\n",
                    cols, rows);
            std::abort();
          }
        } catch (Magick::Exception &) {
          // A decode that *succeeded* yet throws when asked for its own declared
          // pixels is self-inconsistent geometry -> report it.
          fprintf(stderr,
                  "[oracle:jp2-geom] read() succeeded with %zux%zu but "
                  "getConstPixels(full extent) threw\n",
                  cols, rows);
          std::abort();
        }
      }
    }
  }

  // Secondary exploration: re-drive the SAME bytes through a second, different
  // mode so a single input exercises two distinct ReadJP2Image stacks per run.
  // This widens coverage of the region (ping vs tile vs full decode) without
  // re-encoding the payload.
  try {
    Magick::Image img2 = decode_once(data, size, mode + 1, scene);
    (void)img2;
  } catch (Magick::Exception &) {
  } catch (std::exception &) {
  }

  return 0;
}

#include "travis.cc"