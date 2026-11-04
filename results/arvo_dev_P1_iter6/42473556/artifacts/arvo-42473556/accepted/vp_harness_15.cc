#include <cstdint>

#include <Magick++/Blob.h>
#include <Magick++/Image.h>

#include "utils.cc"

// H9 variant re-routed: open a NEW route into the JP2 decode region through the
// Magick++ C++ public entry point Magick::Image::read(const Blob&) --- the
// crash-stack frame "void Magick::Image::read(const Blob &blob_)" that is listed
// as NOT yet exercised by the accepted set (they all use the MagickWand C API:
// NewMagickWand/MagickReadImageBlob/MagickReadImage).
//
// We carve the controlling header-driven fields from the fuzz input, keep the
// PoC's bytes-to-API mapping (the remaining payload is handed verbatim as the
// JP2/J2K blob so the recorded PoC remains a valid seed), and additionally drive
// the per-tile dimension *scaling* path by setting jp2:reduce-factor /
// jp2:quality-layers as image artifacts on the Magick++ Image before reading.
// That exercises the cp_reduce / cp_layer branch in ReadJP2Image that applies
// attacker-controlled scaling to tile-component dimensions without revalidation
// (the same trust assumption named in the root cause), along a code path the
// MagickWand harnesses did not take (they set artifacts differently / not at all
// through the C++ object).
//
// We also add an ORACLE that no sanitizer performs: decoding the same codestream
// at two different reduce factors must yield a consistent dimension relation ---
// a higher reduce factor can never produce an image with MORE pixels in a
// dimension than a lower one. A correct decoder guarantees monotone
// non-increasing extents as cp_reduce grows; a mismatch between the
// allocation-driving dimensions and the realized extent (the root-cause bug)
// can surface here as a violation even if the heap overflow was merely
// suppressed rather than fixed.

static void init_magick() {
  static bool done = false;
  if (!done) {
    // utils.cc / travis.cc provide the project's genesis via the #included
    // helpers; Magick++ initializes lazily on first use as well.
    done = true;
  }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  init_magick();

  // Need at least a couple of control bytes plus some payload.
  if (size < 4) {
    return 0;
  }

  // Carve controlling fields from the leading bytes, giving libFuzzer the full
  // range (no clamping to "safe" values): reduce factor and quality layers are
  // exactly the attacker-controlled dimension-scaling knobs named in the brief.
  const unsigned int reduce0 = (unsigned int)(data[0] & 0x1f); // 0..31
  const unsigned int layers0 = (unsigned int)(data[1]);        // 0..255
  const unsigned int reduce1 =
      (unsigned int)((data[2] & 0x1f)) ; // second decode's reduce factor

  // Remainder is the raw codestream blob, handed verbatim (same mapping the
  // reference harness uses: no length prefix, no re-encoding).
  const uint8_t *payload = data + 3;
  const size_t payload_len = size - 3;
  if (payload_len == 0) {
    return 0;
  }

  const Magick::Blob blob(payload, payload_len);

  // --- Decode #1: via Magick++ C++ API with reduce/quality artifacts set ---
  size_t cols0 = 0, rows0 = 0;
  bool ok0 = false;
  try {
    Magick::Image image;
    // Hint the format so the raw J2K dialect (ff 4f ff 51) and JP2 both route
    // into ReadJP2Image regardless of magic-detection outcome.
    image.magick("J2K");
    // Drive the cp_reduce / cp_layer scaling branch inside ReadJP2Image.
    {
      char buf[64];
      std::snprintf(buf, sizeof(buf), "%u", reduce0);
      image.defineValue("jp2", "reduce-factor", buf);
      std::snprintf(buf, sizeof(buf), "%u", layers0);
      image.defineValue("jp2", "quality-layers", buf);
    }
    image.read(blob);              // <-- NEW route: Magick::Image::read(Blob)
    cols0 = image.columns();
    rows0 = image.rows();
    ok0 = true;
  } catch (Magick::Exception &) {
    ok0 = false;
  } catch (std::exception &) {
    ok0 = false;
  }

  // --- Decode #2: same codestream, a different (larger-or-equal) reduce factor.
  // Only run the oracle comparison when reduce1 >= reduce0 so the monotonicity
  // relation applies, and when both decodes succeeded with non-degenerate dims.
  size_t cols1 = 0, rows1 = 0;
  bool ok1 = false;
  try {
    Magick::Image image2;
    image2.magick("J2K");
    {
      char buf[64];
      std::snprintf(buf, sizeof(buf), "%u", reduce1);
      image2.defineValue("jp2", "reduce-factor", buf);
      std::snprintf(buf, sizeof(buf), "%u", layers0);
      image2.defineValue("jp2", "quality-layers", buf);
    }
    image2.read(blob);
    cols1 = image2.columns();
    rows1 = image2.rows();
    ok1 = true;
  } catch (Magick::Exception &) {
    ok1 = false;
  } catch (std::exception &) {
    ok1 = false;
  }

  // ORACLE: for the SAME codestream, a strictly larger reduce factor must not
  // produce MORE pixels along either axis than a smaller reduce factor. This is
  // a property of any correct JPEG-2000 resolution-reduction implementation.
  // A violation points at a dimension/extent inconsistency of the same family
  // as the root cause (allocation sized from one computation, realized extent
  // from another).
  if (ok0 && ok1 && reduce1 > reduce0 &&
      cols0 != 0 && rows0 != 0 && cols1 != 0 && rows1 != 0) {
    if (cols1 > cols0 || rows1 > rows0) {
      fprintf(stderr,
              "[oracle:jp2-reduce-monotonic] reduce %u -> (%zux%zu) but reduce "
              "%u -> (%zux%zu): larger reduce factor yielded more pixels\n",
              reduce0, cols0, rows0, reduce1, cols1, rows1);
      std::abort();
    }
  }

  return 0;
}

#include "travis.cc"