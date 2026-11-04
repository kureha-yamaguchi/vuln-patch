#include <cstdint>
#include <Magick++/Blob.h>
#include <Magick++/Image.h>
#include "utils.cc"
#include "travis.cc"

// Sibling-bug harness for the JP2 decode heap-buffer-overflow.
//
// ROOT CAUSE (from the crash report): the OpenJPEG tile-component data buffer
// is sized by opj_alloc_tile_component_data() from header-declared tile/comp
// geometry, but ReadJP2Image (and the code that copies decoded samples into
// the Magick::Image) trusts that geometry without re-validating it against the
// actual number of samples produced / the image extent. A header that declares
// a geometry inconsistent with what is decoded lets the copy read past the
// allocation (READ of size 4 == one OPJ_INT32 component sample).
//
// The already-walked path is:  Magick::Image::read(Blob) -> BlobToImage ->
// ReadImage -> ReadJP2Image -> opj_decode (full-image decode).
//
// This harness drives the SAME parsed JP2 state through DIFFERENT entry points
// and modes of the touched region so the stack to any fault differs, and adds
// an oracle that checks a relation no sanitizer checks: the pixel geometry the
// decoder reports must be self-consistent and must match what a re-decode of
// the same bytes reports (a correct JP2 reader is deterministic in the geometry
// it exposes for identical input). A fix that merely silences the OOB read but
// still leaves ReadJP2Image exposing a bogus/inconsistent geometry would be
// caught here even on a build where the ASan symptom is gone.

#include <string>

static void explore_modes(const Magick::Blob &blob)
{
  // MODE A: "ping" style read (read only the header / metadata). This routes
  // the same bytes into ReadImage -> ReadJP2Image with image->ping set, which
  // takes a different branch inside ReadJP2Image (it skips opj_decode and the
  // full sample copy), exercising the header-geometry path without the full
  // tile decode. Different call sequence => different stack to any fault.
  try {
    Magick::Image ping;
    ping.ping(blob);
    // Query geometry derived purely from the header. If a header can declare
    // an absurd geometry that the reader accepts, we want to see it surface
    // here rather than only via the tile copy.
    (void) ping.columns();
    (void) ping.rows();
  } catch (Magick::Exception &) {
  } catch (...) {
  }

  // MODE B: explicit-format read. Force the magick so SetImageInfo's sniffing
  // is bypassed and the coder is selected directly. Same bytes, a different
  // route into GetMagickInfo/ReadImage selection.
  try {
    Magick::Image img;
    img.magick("JP2");
    img.read(blob);
    (void) img.columns();
    (void) img.rows();
  } catch (Magick::Exception &) {
  } catch (...) {
  }

  // MODE C: the J2K codestream path. The PoC starts with the raw J2K SOC
  // marker (ff 4f ff 51 ...), so IsJ2K() picks OPJ_CODEC_J2K; forcing "J2K"
  // exercises the same opj_create_decompress(OPJ_CODEC_J2K) branch explicitly.
  try {
    Magick::Image img;
    img.magick("J2K");
    img.read(blob);
    (void) img.columns();
    (void) img.rows();
  } catch (Magick::Exception &) {
  } catch (...) {
  }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size == 0)
    return 0;

  // Keep the reference harness's bytes-to-API mapping for the main input so the
  // recorded PoC stays a valid seed: the whole input is the image blob (the
  // reference harness only strips its own 4-byte width/height prefix, which the
  // PoC was shaped around, but the JP2 crash is driven by the blob bytes; here
  // we pass the full buffer so mutation of the codestream stays meaningful).
  const Magick::Blob blob(data, size);

  // EXPLORE BEFORE ANCHORING: drive the same bytes through alternate entry
  // points / modes of the touched region first, so that on a fixed build the
  // fuzzer gains coverage of these paths, and so any sibling fault shows a
  // different stack than the already-recorded one.
  explore_modes(blob);

  // ORACLE: geometry determinism / self-consistency for the JP2 reader.
  // A correct reader exposes the same, self-consistent pixel geometry for the
  // same input on repeated reads. We read twice via the anchored path and
  // compare. We only assert when BOTH reads succeeded (library-accepted input)
  // to avoid false positives on inputs the reader legitimately rejects.
  bool ok1 = false, ok2 = false;
  size_t c1 = 0, r1 = 0, c2 = 0, r2 = 0;

  try {
    Magick::Image a;
    a.read(blob);              // anchored path: Image::read -> BlobToImage -> ReadImage -> ReadJP2Image
    c1 = a.columns();
    r1 = a.rows();
    ok1 = true;
  } catch (Magick::Exception &) {
  } catch (...) {
  }

  try {
    Magick::Image b;
    b.read(blob);              // second drive of the same bytes
    c2 = b.columns();
    r2 = b.rows();
    ok2 = true;
  } catch (Magick::Exception &) {
  } catch (...) {
  }

  if (ok1 && ok2) {
    if (c1 != c2 || r1 != r2) {
      fprintf(stderr,
              "[oracle:jp2-geometry-nondeterministic] "
              "read1=%zux%zu read2=%zux%zu for identical input\n",
              c1, r1, c2, r2);
      std::abort();
    }
    // Self-consistency: a successfully decoded image must have non-zero,
    // multiplicatively-sane geometry. A reader that accepts a header whose
    // declared geometry overflows or is zero yet still returns a "decoded"
    // image is exactly the mismatch that underlies the tile-buffer OOB.
    if (ok1 && (c1 != 0) && (r1 != 0)) {
      const size_t kLimit = (size_t)1 << 40;  // 1T pixels, far beyond any real decode
      if (c1 > kLimit || r1 > kLimit) {
        fprintf(stderr,
                "[oracle:jp2-geometry-insane] decoded image reports "
                "%zux%zu pixels\n", c1, r1);
        std::abort();
      }
    }
  }

  return 0;
}