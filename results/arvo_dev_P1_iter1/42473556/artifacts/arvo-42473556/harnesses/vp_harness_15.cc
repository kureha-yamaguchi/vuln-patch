#include <cstdint>
#include <Magick++/Blob.h>
#include <Magick++/Image.h>
#include "utils.cc"
#include "travis.cc"

// Sibling-bug harness for the JP2 heap-buffer-overflow root cause.
//
// Root cause (from the crash report): openjp2 sizes a tile-component data
// buffer from codestream header fields (tile/component geometry) in
// opj_alloc_tile_component_data, and then ReadJP2Image reads pixel data back
// out assuming the image geometry (columns/rows/components) the coder exported
// agrees with that allocation. When the header-declared geometry and the
// decoded tile geometry disagree, ReadJP2Image's READ walks off the end.
//
// The existing set already drives the PoC through Magick::Image::read(Blob)
// -> BlobToImage -> ReadImage -> ReadJP2Image in the default decode mode.
// To add evidence rather than re-find the same crash, this harness:
//
//   1) EXPLORES FIRST with the same bytes through DIFFERENT entry points and
//      modes of the same region before anchoring:
//        - forces the JP2/J2K/JPT coder magick explicitly (different SetImageInfo
//          path and different opj codec selection inside ReadJP2Image),
//        - exercises the "ping" path (image->ping == MagickTrue) which takes a
//          DIFFERENT branch in ReadJP2Image (skips opj_decode),
//        - exercises the single-scene / decoded-tile path by setting
//          subimage/number_scenes (opj_get_decoded_tile instead of opj_decode),
//        - exercises the extract/area path by requesting a crop geometry up
//          front (opj_set_decode_area), a different sizing route into the same
//          allocation logic.
//
//   2) Adds a metamorphic ORACLE that no sanitizer performs: for any image the
//      coder returns successfully, the pixel region it advertises
//      (columns x rows) must be addressable through the public pixel cache.
//      If GetAuthenticPixels for the full advertised extent fails while the
//      image claims non-zero geometry, the coder has exported geometry it does
//      not back with pixels -- the same class of header/allocation disagreement
//      that underlies the overflow, surfaced where ASan is silent.

#include <string>

static void ExercisePixels(Magick::Image &image) {
  // Oracle: advertised geometry must be backed by an accessible pixel region.
  size_t cols = image.columns();
  size_t rows = image.rows();
  if (cols == 0 || rows == 0)
    return;
  // Cap to keep the probe cheap; still meaningful for the relation.
  if (cols > 4096) cols = 4096;
  if (rows > 4096) rows = 4096;
  MagickCore::Image *core = image.image();
  if (core == (MagickCore::Image *) NULL)
    return;
  MagickCore::ExceptionInfo *ex = MagickCore::AcquireExceptionInfo();
  const MagickCore::Quantum *p = MagickCore::GetVirtualPixels(
      core, 0, 0, cols, rows, ex);
  if (p == (const MagickCore::Quantum *) NULL &&
      ex->severity < MagickCore::ErrorException) {
    // The image advertised a non-empty canvas, the cache refused to hand back
    // that canvas, yet nothing raised an error -- geometry/data disagreement.
    fprintf(stderr,
            "[oracle:jp2-geometry-unbacked] advertised %zux%zu but pixel "
            "region inaccessible with no error\n",
            cols, rows);
    MagickCore::DestroyExceptionInfo(ex);
    std::abort();
  }
  MagickCore::DestroyExceptionInfo(ex);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size < 4)
    return 0;

  // Keep the reference harness's bytes->API mapping so the recorded PoC stays
  // a valid seed: the JP2 codestream bytes are the blob payload. We take the
  // first byte only as a mode selector and still feed the FULL input as the
  // blob (the PoC itself begins with the J2K SOC marker ff 4f, so passing the
  // whole buffer keeps it parseable).
  const uint8_t mode = data[0] & 0x03;

  // The payload is the entire input (PoC is a raw J2K codestream).
  const Magick::Blob blob(data, size);

  // ---- EXPLORE: alternate magick + alternate decode modes, same bytes ----
  // We try a secondary route first so coverage accrues before the anchor call.
  {
    try {
      Magick::Image probe;
      // Force the coder family explicitly (different SetImageInfo selection).
      switch (mode) {
        case 0: probe.magick("J2K"); break;
        case 1: probe.magick("JP2"); break;
        case 2: probe.magick("JPT"); break;
        default: probe.magick("J2C"); break;
      }

      // Mode-specific state that selects a different branch inside ReadJP2Image.
      if (mode == 0) {
        // Ping path: image->ping == MagickTrue -> skips opj_decode branch.
        probe.ping(true);
      } else if (mode == 1) {
        // Single decoded-tile path: number_scenes/scene -> opj_get_decoded_tile.
        probe.subImage(0);
        probe.subRange(1);
      } else if (mode == 2) {
        // Extract/area path: request a crop geometry so (columns,rows) != 0
        // before decode -> opj_set_decode_area sizing route.
        probe.size(Magick::Geometry(8, 8));
      }

      probe.read(blob);
      ExercisePixels(probe);
    } catch (Magick::Exception &) {
      // swallow: the explore pass must not mask the anchor.
    } catch (std::exception &) {
    }
  }

  // ---- ANCHOR: the plain decode path, matching the original crash route ----
  {
    try {
      Magick::Image image;
      image.read(blob);
      ExercisePixels(image);
    } catch (Magick::Exception &) {
      return 0;
    } catch (std::exception &) {
      return 0;
    }
  }

  return 0;
}