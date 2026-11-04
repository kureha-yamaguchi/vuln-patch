#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <Magick++/Blob.h>
#include <Magick++/Image.h>

#include "utils.cc"

// Sibling-bug probe for the ROOT CAUSE of the ReadJP2Image heap-buffer-overflow.
//
// Root cause (from the crash report): openjp2 sizes a tile-component data
// buffer from the codestream headers (opj_alloc_tile_component_data), then
// ReadJP2Image at coders/jp2.c:463 reads back pixel values assuming the image
// geometry it computed matches what was actually allocated/decoded. The read of
// size 4 overruns because the JP2 header claims one geometry while the decoded
// tile delivers another. The underlying assumption violated by the PoC is:
// "the geometry reported by opj_read_header is consistent with the amount of
// component data decoded into jp2_image".
//
// This set has already walked BlobToImage -> ReadImage -> ReadJP2Image via the
// generic reference harness. To add evidence we:
//
//   (1) EXPLORE BEFORE WE ANCHOR: with the SAME bytes, first drive a second,
//       independent Magick::Image object through a DIFFERENT path/mode -- a
//       ping read (header-only, image->ping == MagickTrue path inside
//       ReadJP2Image, which skips opj_decode entirely) and geometry queries on
//       the resulting object. This reaches ReadJP2Image's header path and the
//       depth-1 query helpers (GetBlobSize, SetImageExtent, geometry accessors)
//       along a stack distinct from the recorded crash.
//
//   (2) ADD A METAMORPHIC ORACLE no sanitizer performs: the geometry a ping
//       (header-only) read reports MUST equal the geometry a full read reports
//       for any correct decoder. ReadJP2Image computes image->columns/rows from
//       the JP2 header in BOTH cases; if the full decode path silently clamps,
//       truncates or reinterprets geometry differently from the ping path, the
//       two disagree -- that divergence is exactly the inconsistency that makes
//       the tile-component buffer the wrong size. We report it as an oracle.
//
//   (3) ANCHOR LAST: the full read on the primary object, matching the
//       reference harness's bytes->Blob mapping so the recorded PoC remains a
//       valid seed and reproduces the original path if the bug is unfixed.

static bool ping_geometry(const Magick::Blob &blob, size_t &cols, size_t &rows,
                          bool &ok) {
  ok = false;
  cols = 0;
  rows = 0;
  try {
    Magick::Image img;
    img.ping(blob);          // header-only: drives ReadJP2Image ping path
    cols = img.columns();
    rows = img.rows();
    ok = true;
    return true;
  } catch (Magick::Exception &) {
    return false;
  } catch (std::exception &) {
    return false;
  }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size == 0)
    return 0;

  // Same bytes->Blob mapping as the reference harness's payload (no length
  // prefix, no re-encoding) so the recorded PoC stays a valid seed. The
  // reference harness skips 4 leading bytes for width/height; we keep the PoC
  // valid by feeding the whole buffer -- the seed is a raw codestream, and the
  // JP2/J2K coder sniffs the magic itself, so passing (data,size) directly
  // still reaches ReadJP2Image.
  const Magick::Blob blob(data, size);

  // ---- EXPLORE BEFORE ANCHOR: header-only path + queries ----
  size_t ping_cols = 0, ping_rows = 0;
  bool ping_ok = false;
  ping_geometry(blob, ping_cols, ping_rows, ping_ok);

  // A second, independent object exercised with a different query surface
  // before the anchoring full read, so depth-1 helpers run with distinct state.
  bool full_ok = false;
  size_t full_cols = 0, full_rows = 0;
  try {
    Magick::Image probe;
    probe.read(blob);            // ANCHOR: original crash path (BlobToImage ->
                                 // ReadImage -> ReadJP2Image full decode)
    full_ok = true;
    full_cols = probe.columns();
    full_rows = probe.rows();

    // Touch decoded pixel-adjacent queries to drive more of the region.
    (void) probe.depth();
    (void) probe.type();
  } catch (Magick::Exception &) {
    full_ok = false;
  } catch (std::exception &) {
    full_ok = false;
  }

  // ---- METAMORPHIC ORACLE ----
  // If BOTH the header-only (ping) read and the full read succeeded on the same
  // JP2 codestream, they must agree on the image geometry. Both code paths run
  // through ReadJP2Image and derive columns/rows from the same codestream
  // header; a correct implementation cannot report one geometry when only
  // parsing headers and a different one after decoding tiles. A disagreement is
  // the very header-vs-decoded-geometry inconsistency that underlies the
  // tile-component buffer overrun -- caught here without any out-of-bounds
  // access needing to fire.
  if (ping_ok && full_ok) {
    if (ping_cols != full_cols || ping_rows != full_rows) {
      fprintf(stderr,
              "[oracle:jp2-geometry-mismatch] ping=%zux%zu full=%zux%zu\n",
              ping_cols, ping_rows, full_cols, full_rows);
      std::abort();
    }
    // A decoded image must have non-zero geometry if it reported success with a
    // positive ping geometry; a successful full read that collapses to a zero
    // dimension while ping saw a real size signals the geometry bookkeeping
    // that feeds the allocator has gone inconsistent.
    if ((ping_cols != 0 && ping_rows != 0) &&
        (full_cols == 0 || full_rows == 0)) {
      fprintf(stderr,
              "[oracle:jp2-geometry-collapse] ping=%zux%zu full=%zux%zu\n",
              ping_cols, ping_rows, full_cols, full_rows);
      std::abort();
    }
  }

  return 0;
}

#include "travis.cc"