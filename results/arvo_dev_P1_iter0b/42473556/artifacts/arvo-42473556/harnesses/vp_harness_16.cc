#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <Magick++/Blob.h>
#include <Magick++/Image.h>
#include <Magick++/Geometry.h>

#include "utils.cc"

// Sibling-bug probe for the OpenJP2 tile-component allocation overflow reached
// via ReadJP2Image. The original crash was found driving the raw blob through
// Magick::Image::read(const Blob&) with the generic crop harness. This harness
// keeps the SAME bytes-to-API mapping for the main payload (so the recorded
// PoC remains a valid seed) but routes the parsed state through a DIFFERENT
// call sequence and adds metamorphic / invariant oracles that no sanitizer
// performs.
//
// Root cause under test: ReadJP2Image trusts the JP2 codestream's declared
// image geometry / tile-component sizing (opj_alloc_tile_component_data) and
// does not validate it against the actual decoded extent before the library
// indexes into the allocated buffer. A sibling is any other entry path or
// decode mode that drives the same unchecked geometry into the same code.
//
// We explore three things the original path did not:
//   1. Forcing the JP2 coder explicitly via magick(), so SetImageInfo content
//      sniffing is bypassed and the decoder is selected unconditionally.
//   2. Exercising "ping" mode (header only) vs full decode, and the
//      extract/crop decode-area path, which take different branches inside
//      ReadJP2Image (opj_set_decode_area / opj_get_decoded_tile).
//   3. An invariant oracle: a successfully-read image must report geometry
//      consistent with the pixels the library claims to have produced.

static void oracle_check_geometry(const Magick::Image &img) {
  // If the read succeeded, the reported columns/rows must be non-zero and
  // must match what a getConstPixels access over the full frame expects.
  // A fix that merely suppressed the ASAN symptom but left a decoded image
  // with inconsistent (claimed) geometry would be caught here.
  size_t cols = img.columns();
  size_t rows = img.rows();
  if (cols == 0 || rows == 0)
    return;  // nothing claimed; not a violation.

  // Guard against absurd allocations before we touch pixels.
  if (cols > (1u << 20) || rows > (1u << 20))
    return;
  // Product must not overflow size_t meaningfully; bail if it would.
  if (rows != 0 && cols > (size_t(-1) / rows))
    return;

  try {
    Magick::Image probe(img);
    // Access the const pixel cache over the whole claimed extent. If the
    // decoder produced an image whose declared geometry does not actually
    // back that many pixels, the cache / library disagrees with columns()/
    // rows(). We cross-check the two independent geometry reports.
    const Magick::Quantum *px =
        probe.getConstPixels(0, 0, cols, rows);
    if (px == 0) {
      // Library claims a non-empty image but cannot hand back its own
      // full-frame pixels: internal geometry disagreement.
      fprintf(stderr,
              "[oracle:jp2-geom-nopixels] claimed %zux%zu but no pixel cache\n",
              cols, rows);
      std::abort();
    }
    // Independent re-read of geometry must agree with itself.
    if (probe.columns() != cols || probe.rows() != rows) {
      fprintf(stderr,
              "[oracle:jp2-geom-mismatch] copy reports %zux%zu vs %zux%zu\n",
              probe.columns(), probe.rows(), cols, rows);
      std::abort();
    }
  } catch (Magick::Exception &) {
    // Exception on a well-formed accepted image is acceptable (resource
    // limits etc.); do not treat as an invariant violation.
  }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Same carving shape as the reference harness: first 4 bytes are the
  // width/height words, remainder is the image payload. This keeps the
  // recorded PoC a valid seed (its leading bytes drive the crop geometry,
  // the rest is the JP2 codestream).
  if (size < 5)
    return 0;

  uint16_t w, h;
  memcpy(&w, data, sizeof(w));
  memcpy(&h, data + sizeof(w), sizeof(h));

  const uint8_t *payload = data + 4;
  size_t payload_len = size - 4;

  const Magick::Blob blob(payload, payload_len);

  // Select the decode mode from a single input byte we have NOT used for the
  // payload so the payload bytes still map byte-for-byte as in the reference
  // harness. Use the low bits of the first width byte to pick a path.
  unsigned mode = data[0] & 0x3u;

  // Path A: force the JP2 coder explicitly and ping (header only) first,
  // then full read. This drives the image->ping branch inside ReadJP2Image,
  // a different decode branch than the plain read() the original used.
  {
    try {
      Magick::Image image;
      image.magick("JP2");
      // ping reads header / geometry without full pixel decode -> different
      // branch in ReadJP2Image (image->ping == MagickTrue).
      image.ping(blob);
      oracle_check_geometry(image);
    } catch (Magick::Exception &) {
    } catch (std::exception &) {
    }
  }

  // Path B: force the alternate J2K codec path. The coder is chosen by
  // IsJ2K(sans,4) in ReadJP2Image; forcing magick "J2K" exercises the
  // OPJ_CODEC_J2K branch and its own opj_read_header sizing.
  if (mode & 1u) {
    try {
      Magick::Image image;
      image.magick("J2K");
      image.read(blob);
      oracle_check_geometry(image);
    } catch (Magick::Exception &) {
    } catch (std::exception &) {
    }
  }

  // Path C: full read then an immediate crop using the fuzzed geometry.
  // Distinct from Path A/B: this drives the full opj_decode path AND then
  // forces a second geometry-dependent operation on whatever the decoder
  // produced, catching inconsistencies the decoder left behind.
  if (mode & 2u) {
    try {
      Magick::Image image;
      image.magick("JP2");
      image.read(blob);
      oracle_check_geometry(image);

      // Clamp the crop geometry to something sane so we test the crop path
      // rather than an obvious OOM.
      unsigned cw = (w % 4096u) + 1u;
      unsigned ch = (h % 4096u) + 1u;
      image.crop(Magick::Geometry(cw, ch));
      oracle_check_geometry(image);
    } catch (Magick::Exception &) {
    } catch (std::exception &) {
    }
  }

  // Path D (default): let SetImageInfo sniff the format as the original did,
  // but via ping -> read re-entrant use on the same Image object, exercising
  // repeated decode into a reused structure (a different call order).
  if (mode == 0u) {
    try {
      Magick::Image image;
      image.ping(blob);     // first pass: header
      oracle_check_geometry(image);
      image.read(blob);     // second pass: full decode, reusing state
      oracle_check_geometry(image);
    } catch (Magick::Exception &) {
    } catch (std::exception &) {
    }
  }

  return 0;
}

#include "travis.cc"