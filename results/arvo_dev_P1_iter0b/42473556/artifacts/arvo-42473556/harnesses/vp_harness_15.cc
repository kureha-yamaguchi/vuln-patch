#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <Magick++/Blob.h>
#include <Magick++/Image.h>

#include "utils.cc"

// Sibling-bug probe for the JP2 heap-buffer-overflow root cause.
//
// Root cause (from the crash report): ReadJP2Image trusts the tile/component
// geometry that OpenJPEG reports after opj_read_header, and the image
// dimensions / sample layout it then uses to copy pixels out of the decoded
// opj_image_t are NOT re-validated against the buffer OpenJPEG actually
// allocated (opj_alloc_tile_component_data).  A malformed codestream makes the
// reported geometry disagree with the allocation, and the pixel copy reads
// (or the subsequent image population reads) past the end.
//
// The already-found crash walked:
//   Magick::Image::read(Blob) -> BlobToImage -> ReadImage -> ReadJP2Image
// with the default opj_decode() path.
//
// To add NEW evidence we:
//   (1) force the "ping" / header-only inspection path first, so the SAME
//       parsed geometry is exercised through a different call sequence
//       (image.ping()) that never calls opj_decode;
//   (2) then drive the full decode and, crucially, add a metamorphic oracle:
//       the geometry reported by ping() (which comes straight from the JP2
//       header) MUST match the geometry of the fully decoded image.  A correct
//       reader either rejects both consistently or returns the same size from
//       both.  A reader that silently trusts header geometry in one path and
//       allocation-bounded geometry in the other disagrees here -- that
//       disagreement is exactly the trust gap behind the overflow, and no
//       sanitizer reports it unless the mismatch happens to walk off the heap.
//
// The main-input byte mapping is identical to the reference harness
// (16-bit width, 16-bit height prefix, remainder = blob) so the recorded PoC
// stays a valid seed.

static bool safe_dims(const Magick::Image &img, size_t &cols, size_t &rows) {
  try {
    cols = img.columns();
    rows = img.rows();
    return true;
  } catch (Magick::Exception &) {
    return false;
  } catch (...) {
    return false;
  }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  uint16_t Width;
  uint16_t Height;
  if (size < (sizeof(Width) + sizeof(Height)))
    return 0;

  Width = *reinterpret_cast<const uint16_t *>(data);
  Height = *reinterpret_cast<const uint16_t *>(data + sizeof(Width));

  const size_t prefix = sizeof(Width) + sizeof(Height);
  const Magick::Blob blob(data + prefix, size - prefix);

  // ---- Path A: header-only inspection (ping). Exercises the JP2 header
  // geometry extraction (opj_read_header) WITHOUT opj_decode -- a different
  // call sequence into the touched region than the original crash. ----
  bool ping_ok = false;
  size_t ping_cols = 0, ping_rows = 0;
  {
    Magick::Image ping_image;
    try {
      ping_image.ping(blob);
      if (safe_dims(ping_image, ping_cols, ping_rows))
        ping_ok = true;
    } catch (Magick::Exception &) {
      ping_ok = false;
    } catch (...) {
      ping_ok = false;
    }
  }

  // ---- Path B: full decode via the original entry point. Keeps the anchor
  // so the recorded PoC is still meaningful; this is where the known overflow
  // may fire, but we also harvest its reported geometry for the oracle. ----
  bool read_ok = false;
  size_t read_cols = 0, read_rows = 0;
  Magick::Image full_image;
  try {
    full_image.read(blob);
    if (safe_dims(full_image, read_cols, read_rows))
      read_ok = true;
  } catch (Magick::Exception &) {
    read_ok = false;
  } catch (...) {
    read_ok = false;
  }

  // ---- Metamorphic oracle ----
  // If both the header-only path and the full-decode path succeeded on the
  // SAME input, they must agree on the image geometry.  The header path reads
  // the dimensions straight from the codestream; the decode path copies pixels
  // bounded by what OpenJPEG actually allocated.  Disagreement means the two
  // code paths trust two different notions of the image size -- the precise
  // inconsistency that lets a crafted file size an allocation one way and index
  // it another.  A correct reader yields identical geometry from both.
  if (ping_ok && read_ok) {
    if (ping_cols != read_cols || ping_rows != read_rows) {
      fprintf(stderr,
              "[oracle:jp2-geometry-mismatch] ping=%zux%zu decode=%zux%zu\n",
              ping_cols, ping_rows, read_cols, read_rows);
      std::abort();
    }
  }

  // ---- Extra exercise: idempotent re-read of the same blob on the fully
  // decoded image object, a re-entrant call sequence not made by the original
  // harness.  Second read must agree with the first for any correct reader. ----
  if (read_ok) {
    try {
      Magick::Image again;
      again.read(blob);
      size_t c2 = 0, r2 = 0;
      if (safe_dims(again, c2, r2)) {
        if (c2 != read_cols || r2 != read_rows) {
          fprintf(stderr,
                  "[oracle:jp2-reread-mismatch] first=%zux%zu second=%zux%zu\n",
                  read_cols, read_rows, c2, r2);
          std::abort();
        }
      }
    } catch (Magick::Exception &) {
      // A reader that decoded the blob once but throws on an identical second
      // decode is behaving non-deterministically on the same bytes.
      fprintf(stderr, "[oracle:jp2-reread-nondeterministic] "
                      "first decode succeeded, second threw\n");
      std::abort();
    } catch (...) {
      fprintf(stderr, "[oracle:jp2-reread-nondeterministic] "
                      "first decode succeeded, second non-Magick throw\n");
      std::abort();
    }
  }

  return 0;
}

#include "travis.cc"