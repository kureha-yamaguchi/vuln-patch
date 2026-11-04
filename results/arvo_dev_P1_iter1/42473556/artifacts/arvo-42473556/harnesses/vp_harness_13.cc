#include <cstdint>
#include <Magick++/Blob.h>
#include <Magick++/Image.h>
#include "utils.cc"
#include "travis.cc"

// Sibling-bug probe for the JP2 heap-buffer-overflow root cause.
//
// Root cause (from the crash report): ReadJP2Image hands the blob to OpenJPEG,
// which sizes a tile-component buffer from attacker-controlled codestream header
// fields (opj_alloc_tile_component_data), then ReadJP2Image reads out of that
// buffer (coders/jp2.c:463) under the assumption that the image geometry /
// component count it got back from opj_read_header is internally consistent with
// the tile data that was actually decoded. The PoC violates that assumption.
//
// The already-walked path is: Magick::Image::read(Blob) -> BlobToImage ->
// ReadImage -> ReadJP2Image via the generic reference harness. This harness
// instead:
//   1. EXPLORES FIRST: forces the "ping" mode and the "jp2:reduce-factor" /
//      "jp2:quality-layers" options, and the number_scenes/scene branch, so that
//      ReadJP2Image is entered through its OTHER decode branches
//      (opj_get_decoded_tile / ping) before the main opj_decode path.
//   2. Adds a metamorphic oracle: if a JP2 image decodes successfully, the
//      geometry reported by the library (columns*rows*channels) must be
//      consistent with the pixels actually walkable through GetAuthenticPixels.
//      A mismatch here is exactly the class of inconsistency that lets the
//      downstream read overflow -- no sanitizer checks that relation directly.
//
// The PoC bytes-to-API mapping is preserved: (data+4, size-4) becomes the Blob,
// exactly like the reference harness (which skips 4 bytes of width/height).

static void probe_geometry_oracle(Magick::Image &image) {
  // Only meaningful if something actually decoded.
  size_t cols = image.columns();
  size_t rows = image.rows();
  if (cols == 0 || rows == 0)
    return;

  // Access the pixel cache for the full declared geometry. If the declared
  // geometry is larger than what the decoder actually produced, this is where
  // a correct implementation must have already clamped/validated. We read a
  // single representative pixel at the far corner, which must be addressable
  // for ANY correct implementation that reported this geometry.
  try {
    const Magick::Quantum *p = image.getConstPixels(
        static_cast<ssize_t>(cols - 1), static_cast<ssize_t>(rows - 1), 1, 1);
    if (p == 0) {
      // The library told us the image is cols x rows, yet refuses to give us
      // the last pixel. That is an internal inconsistency of the kind that
      // underlies the JP2 overflow: geometry advertised != geometry backed.
      fprintf(stderr,
              "[oracle:jp2-geometry-pixel-null] declared %zux%zu but corner "
              "pixel unavailable\n",
              cols, rows);
      std::abort();
    }
  } catch (Magick::Exception &) {
    // A thrown exception from a *successfully decoded* image's own advertised
    // corner pixel is itself the inconsistency we are hunting.
    fprintf(stderr,
            "[oracle:jp2-geometry-pixel-throw] declared %zux%zu but corner "
            "pixel access threw\n",
            cols, rows);
    std::abort();
  }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Keep the reference harness carving: first 4 bytes reserved (width/height in
  // the original), remainder is the image blob. This keeps the recorded PoC a
  // valid seed.
  if (size < 4)
    return 0;

  const Magick::Blob blob(data + 4, size - 4);

  // ---- EXPLORE BEFORE ANCHOR -------------------------------------------------
  // Drive the SAME input through ReadJP2Image's alternative branches first, so
  // the stack reaching the touched region differs from the already-found path.

  // (A) Ping mode: sets image->ping == MagickTrue, so ReadJP2Image takes neither
  //     opj_decode nor opj_get_decoded_tile -- it exercises the header/geometry
  //     path only. If a sibling bug lives in opj_read_header driven sizing, this
  //     reaches it on a distinct branch.
  try {
    Magick::Image ping_image;
    ping_image.ping(blob);
    // Querying geometry after ping forces the header-derived fields to be read.
    (void)ping_image.columns();
    (void)ping_image.rows();
  } catch (Magick::Exception &) {
  } catch (std::exception &) {
  }

  // (B) reduce-factor / quality-layers options: these flow into
  //     parameters.cp_reduce / parameters.cp_layer inside ReadJP2Image, changing
  //     the tile-component sizing that the overflow depends on. Derive their
  //     values from the fuzzed bytes so mutations explore the space.
  try {
    Magick::Image opt_image;
    unsigned int reduce = data[0] & 0x07;
    unsigned int layers = (data[1] & 0x07) + 1;
    char rbuf[32];
    char lbuf[32];
    std::snprintf(rbuf, sizeof(rbuf), "%u", reduce);
    std::snprintf(lbuf, sizeof(lbuf), "%u", layers);
    opt_image.defineValue("jp2", "reduce-factor", rbuf);
    opt_image.defineValue("jp2", "quality-layers", lbuf);
    opt_image.read(blob);
    probe_geometry_oracle(opt_image);
  } catch (Magick::Exception &) {
  } catch (std::exception &) {
  }

  // (C) scene selection: non-zero number_scenes/scene routes ReadJP2Image into
  //     opj_get_decoded_tile instead of opj_decode -- a different innermost call
  //     for the same codestream, reachable via the subImage/subRange knobs.
  try {
    Magick::Image scene_image;
    scene_image.subImage(1);
    scene_image.subRange(1);
    scene_image.read(blob);
    probe_geometry_oracle(scene_image);
  } catch (Magick::Exception &) {
  } catch (std::exception &) {
  }

  // ---- ANCHOR ----------------------------------------------------------------
  // Finally the canonical path (what the PoC was shaped for), followed by the
  // metamorphic geometry oracle so that on a fixed build (where the known crash
  // is gone) we still get to assert the invariant.
  try {
    Magick::Image image;
    image.read(blob);
    probe_geometry_oracle(image);

    // Idempotence-flavoured check: re-reading the same blob into the same object
    // must not change the advertised geometry. A mismatch indicates state
    // carried over / inconsistent header interpretation.
    size_t c0 = image.columns();
    size_t r0 = image.rows();
    try {
      image.read(blob);
      size_t c1 = image.columns();
      size_t r1 = image.rows();
      if ((c0 != 0 && r0 != 0) && (c1 != 0 && r1 != 0) &&
          (c0 != c1 || r0 != r1)) {
        fprintf(stderr,
                "[oracle:jp2-reread-geometry-drift] first %zux%zu second "
                "%zux%zu for identical blob\n",
                c0, r0, c1, r1);
        std::abort();
      }
    } catch (Magick::Exception &) {
    }
  } catch (Magick::Exception &) {
    return 0;
  } catch (std::exception &) {
    return 0;
  }

  return 0;
}