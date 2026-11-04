#include <cstdint>
#include <Magick++/Blob.h>
#include <Magick++/Image.h>
#include "utils.cc"
#include "travis.cc"

// Sibling-bug harness for the JP2 heap-buffer-overflow originally reported at
// ReadJP2Image (coders/jp2.c:463), reached via Magick::Image::read(const Blob&)
// -> BlobToImage -> ReadImage -> ReadJP2Image.
//
// Root cause: the JP2/J2K codestream header declares tile-component geometry
// (dimensions / tile sizes / component counts) that are trusted when
// opj_alloc_tile_component_data() sizes the decode buffer, but the decode path
// in ReadJP2Image reads back pixel data assuming the image geometry it saw at
// header time still bounds the buffer that was actually allocated. Any input
// that drives a geometry mismatch between the allocated tile-component data and
// the read-back loop is a sibling.
//
// EXPLORE BEFORE ANCHOR: before performing the crashing read(blob) path, we
// exercise other public Magick++ entry points and queries on a second image
// object with the SAME bytes, so that (on a fixed build, or when the mutated
// input does not crash) coverage is gained through alternative routes:
//   - Image::read(Blob, magick)  : forces the JP2 coder regardless of SetImageInfo
//   - Image::ping(Blob)          : image->ping==MagickTrue path in ReadJP2Image
//   - property / attribute queries on the decoded object
// Only after that do we run the plain read(blob) that anchors the PoC.
//
// ORACLE: for any correct decoder, the geometry reported after a successful
// decode (columns/rows) must be consistent with what a ping of the same bytes
// reported, and GetAuthenticPixels over the full reported extent must succeed
// without the library tearing down. A disagreement here catches a fix that
// merely silences the sanitizer symptom while still producing an image whose
// advertised extent does not match its backing store.

static void queryImage(Magick::Image &img)
{
  try {
    // Touch metadata accessors (GetImageProperty / attributes), harmless on
    // any valid image, forces property.c paths.
    (void) img.columns();
    (void) img.rows();
    (void) img.depth();
    (void) img.format();
    (void) img.magick();
    (void) img.attribute("comment");
    (void) img.attribute("jp2:something");
  } catch (Magick::Exception &) {
  }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
  if (size < 4)
    return 0;

  // Same bytes-to-API mapping as the reference harness for the anchor: the
  // entire (data,size) buffer is the image blob (no length prefix, no
  // re-encoding), so the recorded PoC stays a valid seed.
  const Magick::Blob blob(data, size);

  // ---- EXPLORE: alternative routes into the same JP2 decode region --------

  // Route 1: ping the same bytes. ReadJP2Image takes the image->ping==MagickTrue
  // branch here, skipping opj_decode but still running opj_read_header and the
  // geometry setup -- a different path into the touched function.
  unsigned long pingCols = 0, pingRows = 0;
  bool pinged = false;
  try {
    Magick::Image pingImage;
    pingImage.ping(blob);
    pingCols = pingImage.columns();
    pingRows = pingImage.rows();
    pinged = true;
    queryImage(pingImage);
  } catch (Magick::Exception &) {
  }

  // Route 2: force the JP2 coder explicitly via the (Blob, magick) overload.
  // This exercises SetImageInfo / GetMagickInfo with an explicit format name,
  // a different entry path than relying on magic-byte sniffing.
  try {
    Magick::Image forced;
    forced.read(blob, "JP2");
    queryImage(forced);
  } catch (Magick::Exception &) {
  }

  // Route 3: force the raw J2K codestream coder. The PoC starts with the J2K
  // SOC/SIZ markers (ff 4f ff 51 ...), so this is the codestream path that
  // actually reaches opj_create_decompress(OPJ_CODEC_J2K).
  try {
    Magick::Image forcedJ2K;
    forcedJ2K.read(blob, "J2K");
    queryImage(forcedJ2K);
  } catch (Magick::Exception &) {
  }

  // ---- ANCHOR: the exact call that reproduces the recorded PoC ------------

  Magick::Image image;
  bool decoded = false;
  try {
    image.read(blob);
    decoded = true;
  } catch (Magick::Exception &) {
    return 0;
  }

  if (!decoded)
    return 0;

  // ---- ORACLE: geometry / backing-store consistency ----------------------

  unsigned long cols = 0, rows = 0;
  try {
    cols = image.columns();
    rows = image.rows();
  } catch (Magick::Exception &) {
    return 0;
  }

  // Oracle A: a successful decode and a successful ping of identical bytes must
  // report the same canvas geometry. The JP2 root cause is a geometry mismatch
  // between what the header advertised and what was actually allocated/read; a
  // fix that corrects one path but not the other would surface here.
  if (pinged && (pingCols != 0 || pingRows != 0)) {
    if (pingCols != cols || pingRows != rows) {
      fprintf(stderr,
        "[oracle:jp2-ping-decode-geometry] ping=%lux%lu decode=%lux%lu\n",
        pingCols, pingRows, cols, rows);
      std::abort();
    }
  }

  // Oracle B: the advertised extent must be backed by real pixel storage.
  // Walk the full declared extent through the public pixel API; a correct
  // implementation that reports cols x rows must be able to furnish that many
  // pixels. Bound the work to avoid timeouts on legitimately-large images.
  if (cols != 0 && rows != 0 &&
      (unsigned long long)cols * rows <= (1ULL << 22)) {
    try {
      // getConstPixels over the whole image forces the cache to realise the
      // entire backing store that the decoder claimed to produce.
      const Magick::Quantum *p = image.getConstPixels(0, 0, cols, rows);
      if (p == (const Magick::Quantum *) NULL) {
        fprintf(stderr,
          "[oracle:jp2-null-backing-store] image reports %lux%lu "
          "but pixel cache for full extent is NULL\n", cols, rows);
        std::abort();
      }
    } catch (Magick::Exception &) {
      // Library-reported failure to materialise the pixels for an extent it
      // itself advertised is an internal inconsistency of the same family.
      fprintf(stderr,
        "[oracle:jp2-extent-unbacked] image reports %lux%lu but pixel "
        "retrieval over that extent threw\n", cols, rows);
      std::abort();
    }
  }

  return 0;
}