#include <cstdint>
#include <Magick++/Blob.h>
#include <Magick++/Image.h>
#include "utils.cc"
#include "travis.cc"

// Sibling-bug harness for the JP2 heap-buffer-overflow root cause.
//
// Root cause (from the crash report): the JP2 codec computes a tile component
// data buffer size (opj_alloc_tile_component_data) from header-declared tile /
// image dimensions, then decodes into it. When the header's declared geometry
// is inconsistent with what the codestream actually produces, ReadJP2Image
// reads past the allocation. The shared assumption up the stack
// (Image::read -> BlobToImage -> ReadImage -> ReadJP2Image) is that the
// header-declared image geometry is self-consistent and matches the pixel data.
//
// This harness does NOT drive the original path first-off. Instead it:
//   1) EXPLORES the region via a different entry point and mode BEFORE the
//      anchored read: it forces the codec selection by pre-tagging the blob
//      magick ("J2K" vs "JP2"), uses ping mode (header-only parse) and the
//      extract/crop ("decode area") sub-path, so the stack into the touched
//      coder differs from the already-found one.
//   2) After the parse, if an image survived, applies an ORACLE: the geometry
//      reported by the public API must be internally consistent (non-zero
//      dimensions actually back a readable pixel region). A decoder that
//      reports columns/rows it cannot supply is exactly the mismatch behind
//      the overflow; this fires where no sanitizer would if a future fix only
//      clamps the allocation but leaves the reported geometry wrong.
//   3) Only last does it fall back to a plain read, so on the fixed build the
//      whole exploration runs.

static void run_variant(const Magick::Blob &blob, unsigned mode) {
  Magick::Image image;

  // Force a specific decoder selection by tagging the container format.
  // This routes the SAME bytes through a different codec-selection branch
  // inside ReadJP2Image than the default (magick inferred from the blob).
  switch (mode & 3) {
    case 0: image.magick("J2K"); break;
    case 1: image.magick("JPT"); break;
    case 2: image.magick("JP2"); break;
    default: break; // let SetImageInfo decide
  }

  if (mode & 4) {
    // Header-only parse path (ping). Different sub-branch in the coder.
    image.ping(true);
  }

  if (mode & 8) {
    // Drive the "decode area" / extract branch: a non-empty extract geometry
    // sets image->columns/rows before the codec decode, exercising
    // opj_set_decode_area rather than plain opj_decode.
    try {
      image.crop(Magick::Geometry(16, 16, 0, 0));
    } catch (Magick::Exception &) {
    }
  }

  try {
    image.read(blob);
  } catch (Magick::Exception &) {
    return;
  }

  // ---- Oracle: reported geometry must back a readable pixel region. ----
  // Any correct decoder that returns an image with columns*rows > 0 must be
  // able to hand out at least one pixel row of that width. If the reported
  // dimensions are a lie (the geometry/data mismatch that underlies the
  // overflow), this disagreement is observable through the public API even
  // when the allocation itself was clamped by a partial fix.
  size_t cols = image.columns();
  size_t rows = image.rows();

  if (cols == 0 || rows == 0)
    return;

  // Cap work so the oracle stays cheap; the inconsistency shows up on row 0.
  try {
    // getConstPixels throws or returns null if the claimed region is not
    // actually materialisable.
    MagickCore::ExceptionInfo *ex = MagickCore::AcquireExceptionInfo();
    const MagickCore::Quantum *p = MagickCore::GetVirtualPixels(
        image.constImage(), 0, 0, cols, 1, ex);
    bool had_error = (ex->severity > MagickCore::UndefinedException);
    ex = MagickCore::DestroyExceptionInfo(ex);

    if (p == (const MagickCore::Quantum *) NULL && !had_error) {
      // Image claims a non-empty width but cannot yield its first pixel row,
      // and reported no exception while doing so: a silent geometry/data
      // mismatch — the same class of inconsistency the overflow stems from.
      fprintf(stderr,
              "[oracle:jp2-geometry-mismatch] image reports %zux%zu but row 0 "
              "of width %zu is not readable with no exception\n",
              cols, rows, cols);
      std::abort();
    }
  } catch (Magick::Exception &) {
    // A thrown exception here is a legitimate rejection, not a violation.
  }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size < 1)
    return 0;

  // Keep the reference harness's bytes->Blob mapping so the recorded PoC is a
  // valid seed: the first byte selects the exploration variant, the rest is
  // the raw image blob passed to the API unmodified.
  unsigned mode = data[0];
  const Magick::Blob blob(data + 1, size - 1);

  // Explore a different codec-selection / mode / call-sequence branch BEFORE
  // the plain read, so function coverage up the touched call graph differs
  // from the already-walked path.
  run_variant(blob, mode);

  // Also exercise the no-tag, whole-input mapping (closest to the reference
  // harness) as a second object, so a mutated PoC can still reach the plain
  // path on the fixed build after the exploration above.
  {
    const Magick::Blob blob2(data, size);
    Magick::Image image2;
    try {
      image2.read(blob2);
    } catch (Magick::Exception &) {
    }
  }

  return 0;
}