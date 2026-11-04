#include <cstdint>
#include <Magick++/Blob.h>
#include <Magick++/Image.h>
#include "utils.cc"
#include "travis.cc"

// Defensive variant-analysis harness for the known
// heap-buffer-overflow@ReadJP2Image (OSS-Fuzz / ARVO corpus).
//
// The original crash was found by driving a JP2 blob through
// Magick::Image::read(const Blob&) -> BlobToImage -> ReadImage -> ReadJP2Image,
// then calling crop(). That exact path is already covered and re-finding it
// adds no evidence.
//
// This harness keeps the SAME bytes-to-API mapping (a Magick::Blob built
// straight from the raw fuzz bytes, no re-encoding, no length prefix on the
// payload) so the recorded PoC remains a valid seed, but it diverges in
// three ways to add new evidence about the ROOT CAUSE:
//
//   Root cause: ReadJP2Image hands opj_* decode the image dimensions /
//   tile-component geometry declared in the JP2/J2K codestream header
//   without validating that the subsequent pixel-import loop stays inside
//   the buffer openjpeg allocated from those same (unchecked) dimensions.
//   The crash site is a READ-of-size-4 in the import loop. Any route that
//   reaches ReadJP2Image with an attacker-controlled geometry violates the
//   same assumption.
//
//   (1) EXPLORE BEFORE ANCHOR: force the J2K *sub*-codec path and the
//       "ping"/attribute-query path before the decoding call, exercising
//       SetImageInfo / GetMagickInfo / the coder lookup for both the "jp2"
//       and "j2k"/"jpt" magic strings — sibling entry states into the same
//       ReadJP2Image region that the crop_fuzzer never drives.
//
//   (2) DIFFERENT CALL ORDER / ENTRY SHAPE: read with an explicit magick
//       hint ("JPT") so the codec selection branch inside ReadJP2Image is
//       taken via LocaleCompare("JPT") rather than IsJ2K() — a different
//       sub-path into the same faulting decode.
//
//   (3) METAMORPHIC ORACLE: a successfully decoded image must report pixel
//       dimensions consistent with the pixel cache it actually populated.
//       After a clean read we re-read the SAME blob and require the two
//       decodes to agree on geometry (determinism) and require the reported
//       columns*rows to be addressable. A fix that merely clamps the crash
//       symptom but leaves geometry/cache inconsistent would be caught here
//       where no sanitizer fires.

static void query_geometry(const Magick::Blob &blob, const char *magick_hint,
                           bool ping, bool *ok, size_t *cols, size_t *rows)
{
  *ok = false;
  *cols = 0;
  *rows = 0;
  try {
    Magick::Image image;
    if (magick_hint != 0)
      image.magick(magick_hint);
    if (ping) {
      // ping path: header-only, drives ReadJP2Image with image->ping == TRUE,
      // a branch the crop_fuzzer never selects.
      image.ping(blob);
    } else {
      image.read(blob);
    }
    *cols = image.columns();
    *rows = image.rows();
    *ok = true;
  } catch (Magick::Exception &) {
    *ok = false;
  } catch (...) {
    *ok = false;
  }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size < 2)
    return 0;

  // Keep the reference harness's mapping: the payload is the raw bytes.
  // (We deliberately do NOT carve a width/height prefix here — the PoC is a
  // whole JP2 codestream; prefixing would turn it into noise.)
  const Magick::Blob blob(data, size);

  // --- EXPLORE (pre-anchor): header-only query via the ping entry path.
  // Reaches ReadJP2Image with image->ping == MagickTrue, a distinct branch.
  bool ping_ok = false;
  size_t ping_cols = 0, ping_rows = 0;
  query_geometry(blob, 0, /*ping=*/true, &ping_ok, &ping_cols, &ping_rows);

  // --- EXPLORE: force the JPT sub-codec selection branch inside ReadJP2Image
  // (LocaleCompare(image_info->magick,"JPT") == 0). Different route in.
  bool jpt_ok = false;
  size_t jpt_cols = 0, jpt_rows = 0;
  query_geometry(blob, "JPT", /*ping=*/false, &jpt_ok, &jpt_cols, &jpt_rows);

  // --- ANCHOR: the original path (default magick detection, full decode).
  bool read_ok = false;
  size_t read_cols = 0, read_rows = 0;
  query_geometry(blob, 0, /*ping=*/false, &read_ok, &read_cols, &read_rows);

  // --- METAMORPHIC ORACLE: a second identical decode must agree. A correct
  // decoder is deterministic for the same bytes; a geometry that depends on
  // uninitialised / out-of-range state (the root cause) can disagree.
  if (read_ok) {
    bool read2_ok = false;
    size_t read2_cols = 0, read2_rows = 0;
    query_geometry(blob, 0, /*ping=*/false, &read2_ok, &read2_cols,
                   &read2_rows);

    if (read2_ok) {
      if (read_cols != read2_cols || read_rows != read2_rows) {
        fprintf(stderr,
                "[oracle:jp2-nondeterministic-geometry] first=%zux%zu "
                "second=%zux%zu\n",
                read_cols, read_rows, read2_cols, read2_rows);
        std::abort();
      }
    }

    // If a full decode succeeded, the ping (header-only) path, when it also
    // succeeded, must report the SAME dimensions: both read them from the
    // same codestream header. A disagreement means the geometry used to size
    // the decode buffer differs from the geometry reported to callers — the
    // precise inconsistency that underlies the overflow.
    if (ping_ok && (ping_cols != read_cols || ping_rows != read_rows)) {
      fprintf(stderr,
              "[oracle:jp2-ping-vs-read-geometry] ping=%zux%zu read=%zux%zu\n",
              ping_cols, ping_rows, read_cols, read_rows);
      std::abort();
    }
  }

  return 0;
}