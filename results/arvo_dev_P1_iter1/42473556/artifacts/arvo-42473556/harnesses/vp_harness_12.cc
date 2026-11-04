#include <cstdint>
#include <Magick++/Blob.h>
#include <Magick++/Image.h>
#include "utils.cc"
#include "travis.cc"

// Distinct-finding strategy:
//
// The known crash is a heap-buffer-overflow READ inside ReadJP2Image, where
// openjp2 sizes a tile-component data buffer from the codestream header
// (opj_alloc_tile_component_data) but the actual decode reads outside it.
// The root cause is a mismatch between the geometry the JP2/J2K header
// ADVERTISES (component sizes / tile grid) and the geometry the decoder
// actually honours when it fills pixels.
//
// This set already walked the path:
//     Magick::Image::read(Blob) -> BlobToImage -> ReadImage -> ReadJP2Image
// through the default decode mode (opj_decode). That re-finds the recorded
// crash. To add NEW evidence we:
//
//   1. Route the SAME input shape through the "ping" mode first
//      (image.ping(blob)). This makes ReadJP2Image take the
//      image->ping == MagickFalse == false branch and SKIP opj_decode,
//      exercising opj_read_header + geometry-reporting without the tile
//      decode. The parsed-but-not-decoded header geometry is where the
//      mismatch originates, so ping reaches ReadJP2Image along a different
//      internal path (different call sequence into the touched region).
//
//   2. After a successful ping, we read the SAME blob fully and apply a
//      metamorphic oracle no sanitizer performs: the dimensions reported by
//      a header-only parse (ping) must equal the dimensions reported by a
//      full decode of the identical bytes. A decoder that advertises one
//      geometry in the header and materialises another is exactly the
//      root-cause class here (buffer sized for header geometry, pixels for a
//      different geometry). Any disagreement is reported via [oracle:*].
//
// The fuzzer's first input is the recorded PoC, so the full-decode call may
// still crash on the vulnerable build. On the fixed build, where the crash is
// gone, both the ping path and the geometry oracle run and explore further.

static bool g_initialized = false;

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size < 1)
    return 0;

  // Keep the reference harness's bytes-to-API mapping: the whole buffer is the
  // image blob (no length prefix, no re-encoding). We deliberately do NOT carve
  // width/height off the front here: the crop_fuzzer did, but for driving the
  // JP2 decoder the codestream itself carries the geometry, and feeding the
  // full buffer keeps the recorded PoC a valid seed.
  const Magick::Blob blob(data, size);

  // ---- EXPLORE BEFORE ANCHOR -------------------------------------------
  // Drive the header-only path first (image->ping == MagickFalse inside
  // ReadJP2Image is set via the ping flag; ping mode skips opj_decode). This
  // reaches ReadJP2Image / BlobToImage / ReadImage via a different internal
  // branch than the default decode, giving the touched region a distinct
  // call sequence.
  bool haveHeaderGeom = false;
  size_t headerCols = 0, headerRows = 0;

  {
    Magick::Image pingImage;
    try {
      pingImage.ping(blob);
      headerCols = pingImage.columns();
      headerRows = pingImage.rows();
      haveHeaderGeom = true;
    } catch (Magick::Exception &) {
      // header rejected -> nothing to compare; fall through.
    } catch (std::exception &) {
    }
  }

  // ---- ANCHOR ----------------------------------------------------------
  // Full decode of the identical bytes: this is the original crash path
  // (Image::read -> BlobToImage -> ReadImage -> ReadJP2Image -> opj_decode).
  Magick::Image fullImage;
  bool haveFullGeom = false;
  size_t fullCols = 0, fullRows = 0;
  try {
    fullImage.read(blob);
    fullCols = fullImage.columns();
    fullRows = fullImage.rows();
    haveFullGeom = true;
  } catch (Magick::Exception &) {
    return 0;
  } catch (std::exception &) {
    return 0;
  }

  // ---- METAMORPHIC ORACLE ---------------------------------------------
  // A correct reader must advertise, in the header-only parse, the SAME
  // canvas geometry it materialises in a full decode of the identical bytes.
  // A mismatch is the fingerprint of the root cause: buffer geometry from the
  // header disagreeing with the geometry actually produced.
  if (haveHeaderGeom && haveFullGeom) {
    if (headerCols != fullCols || headerRows != fullRows) {
      fprintf(stderr,
              "[oracle:jp2-ping-vs-decode-geometry] ping reported %zux%zu but "
              "full decode produced %zux%zu for identical bytes\n",
              headerCols, headerRows, fullCols, fullRows);
      std::abort();
    }
  }

  // Touch the decoded pixels to force any lazily-detected inconsistency to
  // surface (and to exercise GetAuthenticPixels on the decoded canvas).
  if (haveFullGeom && fullCols != 0 && fullRows != 0) {
    try {
      fullImage.modifyImage();
      (void) fullImage.getConstPixels(0, 0, fullImage.columns(),
                                      fullImage.rows());
    } catch (Magick::Exception &) {
    } catch (std::exception &) {
    }
  }

  (void) g_initialized;
  return 0;
}