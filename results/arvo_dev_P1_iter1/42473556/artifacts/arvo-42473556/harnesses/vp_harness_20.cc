#include <cstdint>

#include <Magick++/Blob.h>
#include <Magick++/Image.h>

#include "utils.cc"

// Defensive variant-analysis harness for the JP2 heap-buffer-overflow root
// cause (openjpeg tile-component data sizing vs. ReadJP2Image pixel copy).
//
// The already-walked path is: Blob -> Magick::Image::read(Blob) ->
// BlobToImage -> ReadImage -> ReadJP2Image, decoding via the default
// full-decode (opj_decode) path. The recorded PoC crashes there.
//
// This harness explores a DIFFERENT entry/mode into the SAME region, and
// adds an oracle that no sanitizer performs:
//
//  * It drives the SAME bytes through the forced-"JP2"/"J2K"/"JPT" magick
//    (bypassing SetImageInfo content sniffing in BlobToImage), and through
//    the single-tile decode path (number_scenes/scene set) instead of the
//    full-image opj_decode path the original crash took. opj_get_decoded_tile
//    is a distinct call site in ReadJP2Image, so the stack to the fault
//    differs from the already-found crash.
//
//  * It also runs a "ping" (header-only) read first. A ping read must never
//    report larger dimensions than a full read of the identical input would
//    — the full read either yields an image with the same geometry or fails.
//    If ping advertises geometry that the full decode then cannot honor
//    (0-column/0-row images reporting nonzero size, or ping geometry that
//    shrinks after full decode in a way that implies the header lied about
//    the pixel buffer size), that is exactly the class of header/data
//    disagreement that underlies the tile-data overflow. We report it.

static Magick::Image::Image() = delete;  // never used; placeholder to avoid misuse

static bool TryReadWithMagick(const uint8_t *data, size_t size,
                              const char *magick, bool ping,
                              bool as_tile,
                              size_t *columns, size_t *rows,
                              bool *succeeded)
{
  *columns = 0;
  *rows = 0;
  *succeeded = false;
  try {
    Magick::Blob blob(data, size);
    Magick::Image image;
    if (magick != nullptr)
      image.magick(magick);
    if (ping) {
      // header-only read: exercises opj_read_header without full tile decode
      image.ping(blob);
    } else {
      if (as_tile) {
        // Route into the single-tile decode path of ReadJP2Image
        // (opj_get_decoded_tile) rather than the opj_decode full path.
        image.subImage(0);
        image.subRange(1);
      }
      image.read(blob);
    }
    *columns = image.columns();
    *rows = image.rows();
    *succeeded = true;
    return true;
  } catch (Magick::Exception &) {
    return false;
  } catch (std::exception &) {
    return false;
  }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size < 4)
    return 0;

  // Keep the reference harness's byte->Blob mapping so the recorded PoC is a
  // valid seed, but DO NOT consume Width/Height and DO NOT call crop(): we
  // want the full payload to reach the JP2 decoder, and we steer it through
  // different modes. Use one carve byte purely to pick the forced magick,
  // leaving the bulk of the bytes (and the PoC's leading ff 4f ff 51 J2K
  // signature) intact at the front of the blob for the decoder to sniff.
  const char *magicks[] = { nullptr, "JP2", "J2K", "JPT" };
  unsigned sel = data[size - 1] & 0x03u;
  const char *magick = magicks[sel];

  // --- EXPLORE BEFORE ANCHOR -------------------------------------------
  // (1) Ping (header-only) read with forced magick. Reaches ReadJP2Image
  //     via BlobToImage/ReadImage along the image->ping == MagickTrue branch,
  //     which the original full-decode crash did not take.
  size_t ping_cols = 0, ping_rows = 0;
  bool ping_ok = false;
  TryReadWithMagick(data, size, magick, /*ping=*/true, /*as_tile=*/false,
                    &ping_cols, &ping_rows, &ping_ok);

  // (2) Single-tile decode path (opj_get_decoded_tile) with forced magick.
  //     Different innermost call site inside ReadJP2Image than opj_decode.
  size_t tile_cols = 0, tile_rows = 0;
  bool tile_ok = false;
  TryReadWithMagick(data, size, magick, /*ping=*/false, /*as_tile=*/true,
                    &tile_cols, &tile_rows, &tile_ok);

  // --- ANCHOR ----------------------------------------------------------
  // (3) Full decode, the original crashing path, but with forced magick so
  //     the route through BlobToImage/ReadImage differs from pure sniffing.
  size_t full_cols = 0, full_rows = 0;
  bool full_ok = false;
  TryReadWithMagick(data, size, magick, /*ping=*/false, /*as_tile=*/false,
                    &full_cols, &full_rows, &full_ok);

  // --- ORACLE ----------------------------------------------------------
  // Metamorphic invariant: a successful header-only ping must not advertise
  // geometry that a subsequent successful full decode of the IDENTICAL input
  // contradicts. If both succeed, the reported dimensions must match. A
  // header that claims one size while the pixel buffer is sized for another
  // is precisely the sizing disagreement behind the tile-data overflow;
  // catching it here flags the bug even on a build where the crash symptom
  // was merely suppressed.
  if (ping_ok && full_ok) {
    if (ping_cols != full_cols || ping_rows != full_rows) {
      fprintf(stderr,
              "[oracle:jp2-ping-full-geometry-mismatch] "
              "ping=%zux%zu full=%zux%zu magick=%s\n",
              ping_cols, ping_rows, full_cols, full_rows,
              magick ? magick : "(auto)");
      std::abort();
    }
  }

  // A tile decode that succeeds must agree with the full decode geometry when
  // both are available (single-tile images are common in these PoCs).
  if (tile_ok && full_ok) {
    if ((tile_cols > full_cols) || (tile_rows > full_rows)) {
      fprintf(stderr,
              "[oracle:jp2-tile-exceeds-full-geometry] "
              "tile=%zux%zu full=%zux%zu magick=%s\n",
              tile_cols, tile_rows, full_cols, full_rows,
              magick ? magick : "(auto)");
      std::abort();
    }
  }

  return 0;
}

#include "travis.cc"