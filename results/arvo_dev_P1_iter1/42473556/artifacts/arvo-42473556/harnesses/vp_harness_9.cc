#include <cstdint>

#include <Magick++/Blob.h>
#include <Magick++/Image.h>

#include "utils.cc"

#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>

// Defensive variant-analysis harness for the JP2 heap-buffer-overflow root
// cause reached via BlobToImage -> ReadImage -> ReadJP2Image.
//
// Strategy to add NEW evidence rather than re-walk the known path:
//
//  (1) EXPLORE BEFORE ANCHOR.  With the same PoC-shaped bytes, first drive the
//      parsed-blob state through a DIFFERENT entry point into the same region:
//      ping-read (image.ping = true), which steers ReadJP2Image down its
//      `image->ping == MagickFalse` branch *false* path (header-only), and
//      then a size-query / property path.  These exercise OpenBlob, ReadBlob,
//      SeekBlob, GetBlobSize, opj_read_header and the header-sizing logic
//      without hitting the tile-decode allocation that the recorded crash
//      sits behind — a different call sequence into the touched coder.
//
//  (2) ORACLE.  ImageMagick caps pixel dimensions via MagickMaxImageColors /
//      the area-limit policy; a correct JP2 header parse must never report
//      geometry that the subsequent full decode cannot describe.  After a
//      successful ping we assert an invariant that any correct decoder must
//      honour: if the header claims columns/rows, those must be representable
//      (non-zero-product only when both non-zero) and a successful full read
//      of the SAME blob must agree with the ping-reported geometry.  A
//      disagreement between ping-geometry and decoded-geometry is a bug no
//      sanitizer flags.
//
//  (3) ANCHOR LAST.  Finally perform the ordinary full read (the recorded
//      crash path) so the seed still reproduces on the vulnerable build and
//      so the fixed build gets explored from here.

static bool g_initialized = false;

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size < 4)
    return 0;

  // Same bytes-to-API mapping as the reference harness: the whole buffer is
  // the image blob (no length prefix, no re-encoding). We force the JP2 coder
  // so the PoC drives the vulnerable decoder regardless of magick sniffing.
  const Magick::Blob blob(static_cast<const void *>(data), size);

  // ---- (1) EXPLORE: ping-read path (header only, different branch) --------
  bool ping_ok = false;
  size_t ping_cols = 0, ping_rows = 0;
  try {
    Magick::Image ping_image;
    ping_image.magick("JP2");
    ping_image.ping(blob);          // -> BlobToImage -> ReadImage -> ReadJP2Image (ping branch)
    ping_cols = ping_image.columns();
    ping_rows = ping_image.rows();
    ping_ok = true;
  } catch (Magick::Exception &) {
    ping_ok = false;
  } catch (std::exception &) {
    ping_ok = false;
  }

  // ---- (2) ORACLE: header-geometry sanity ---------------------------------
  // Any correct header parse must not report a geometry whose product
  // overflows the representable area while still claiming both dims non-zero.
  if (ping_ok && ping_cols != 0 && ping_rows != 0) {
    const unsigned long long area =
        static_cast<unsigned long long>(ping_cols) *
        static_cast<unsigned long long>(ping_rows);
    // A single tile component is allocated as width*height*sizeof(int32).
    // If columns*rows already exceeds what any sane buffer can hold, the
    // header accepted a geometry the decoder cannot honour.
    const unsigned long long kSaneAreaCap = 1ULL << 40; // 1Ti pixels
    if (area > kSaneAreaCap) {
      fprintf(stderr,
              "[oracle:jp2-header-geometry] ping reported %zux%zu (area %llu) "
              "that no correct decoder can allocate\n",
              ping_cols, ping_rows, area);
      std::abort();
    }
  }

  // ---- Metamorphic: ping geometry must match full-decode geometry ---------
  // Drive the SAME blob through the full decode path and, if both succeed,
  // require the reported dimensions to agree. A correct implementation parses
  // the SIZ header identically in both modes.
  bool full_ok = false;
  size_t full_cols = 0, full_rows = 0;
  try {
    Magick::Image full_image;
    full_image.magick("JP2");
    full_image.read(blob);          // ANCHOR: BlobToImage -> ReadImage -> ReadJP2Image (decode branch)
    full_cols = full_image.columns();
    full_rows = full_image.rows();
    full_ok = true;
  } catch (Magick::Exception &) {
    full_ok = false;
  } catch (std::exception &) {
    full_ok = false;
  }

  if (ping_ok && full_ok) {
    if (ping_cols != full_cols || ping_rows != full_rows) {
      fprintf(stderr,
              "[oracle:jp2-ping-vs-decode] ping geometry %zux%zu disagrees "
              "with decoded geometry %zux%zu for identical blob\n",
              ping_cols, ping_rows, full_cols, full_rows);
      std::abort();
    }
  }

  return 0;
}

#include "travis.cc"