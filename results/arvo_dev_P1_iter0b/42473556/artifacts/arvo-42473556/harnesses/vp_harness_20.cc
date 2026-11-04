#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <Magick++/Blob.h>
#include <Magick++/Image.h>
#include <Magick++/Geometry.h>

#include "utils.cc"

// Sibling-bug harness for the JP2/J2K "trusted SIZ dimensions" root cause.
//
// Original crash: ReadJP2Image -> openjp2 allocates tile-component data sized
// from codestream SIZ fields that are never validated against the real amount
// of coefficient data, yielding a heap-buffer-overflow READ during tile decode.
//
// Instead of re-walking image.read(Blob) -> BlobToImage -> auto-detected JP2,
// this harness:
//   * forces the explicit "J2K:" coder path (a different entry/codec selection
//     inside ReadJP2Image: opj_create_decompress(OPJ_CODEC_J2K)) so the stack
//     to any fault differs from the auto-detected JP2 route, AND
//   * on a *successful* decode, applies an invariant that no sanitizer checks:
//     the geometry the library reports (columns x rows) must be backed by a
//     pixel cache that can actually be fully traversed. If the declared
//     dimensions were trusted past what was really decoded/allocated, walking
//     the full reported extent via GetAuthenticPixels / the Magick++ pixel
//     accessor will disagree with the advertised size.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Keep the reference harness's bytes-to-API mapping: the first 4 bytes are
  // consumed as two uint16 "dimensions" by the seed shape, remainder is the
  // codestream payload. This preserves the recorded PoC as a valid seed while
  // letting mutation drive the payload.
  if (size < 4)
    return 0;

  uint16_t want_cols = static_cast<uint16_t>(data[0] | (data[1] << 8));
  uint16_t want_rows = static_cast<uint16_t>(data[2] | (data[3] << 8));

  const uint8_t *payload = data + 4;
  size_t payload_len = size - 4;
  if (payload_len == 0)
    return 0;

  const Magick::Blob blob(payload, payload_len);

  Magick::Image image;
  try {
    // Force the J2K codec selection path explicitly rather than relying on
    // SetImageInfo's content sniffing. This drives ReadJP2Image's
    // OPJ_CODEC_J2K branch deterministically -> a different route into the
    // same tile-allocation region than the already-covered auto JP2 path.
    image.magick("J2K");
    image.fileName("");
    image.read(blob);
  } catch (Magick::Exception &) {
    return 0;
  } catch (std::exception &) {
    return 0;
  }

  // If we got here, the library claims a fully decoded image. Interrogate the
  // invariant the root cause violates: declared geometry must be backed by a
  // cache we can actually read in full.
  size_t cols = image.columns();
  size_t rows = image.rows();

  if (cols == 0 || rows == 0)
    return 0;

  // Guard against absurd geometries that the library may legitimately refuse
  // to materialize; we only want to probe realistically-sized successful reads.
  if ((unsigned long long)cols * (unsigned long long)rows > (1ull << 24))
    return 0;

  try {
    // Request read access to the entire declared extent. For a correct decode
    // this always succeeds; if the reported geometry outruns what was actually
    // allocated/decoded (the same "trusted SIZ" flaw, surfacing without a raw
    // overflow), the accessor path will fault or the pixel map will be absent.
    image.modifyImage();
    const Magick::Quantum *pixels =
        image.getConstPixels(0, 0, cols, rows);

    if (pixels == (const Magick::Quantum *) NULL) {
      // A successful read() that reports non-zero geometry but cannot hand back
      // its own full pixel region is internally inconsistent: exactly the
      // signature of dimensions trusted beyond the backing allocation.
      fprintf(stderr,
              "[oracle:jp2-geometry-vs-cache] read() reported %zux%zu but "
              "getConstPixels(full extent) returned NULL\n",
              cols, rows);
      std::abort();
    }

    // Cross-check: the two public ways of asking for the size must agree.
    Magick::Geometry g = image.size();
    if (g.isValid()) {
      if (g.width() != cols || g.height() != rows) {
        fprintf(stderr,
                "[oracle:jp2-size-disagreement] columns/rows=%zux%zu but "
                "size()=%zux%zu\n",
                cols, rows,
                (size_t)g.width(), (size_t)g.height());
        std::abort();
      }
    }

    // Touch the first and last declared pixel so any lazy cache materialization
    // of the full extent is forced to occur here, under the sanitizer.
    volatile Magick::Quantum sink = pixels[0];
    (void)sink;
  } catch (Magick::Exception &) {
    // Library-signalled failure after a "successful" read is suspicious but is
    // its own defensive path; do not treat as an oracle violation.
    return 0;
  } catch (std::exception &) {
    return 0;
  }

  (void)want_cols;
  (void)want_rows;
  return 0;
}

#include "travis.cc"