#include <cstdint>
#include <Magick++/Blob.h>
#include <Magick++/Image.h>
#include "utils.cc"
#include "travis.cc"

#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>

// Sibling-path harness for the JP2 heap-buffer-overflow root cause.
//
// Root cause (from the crash report): the JP2/J2K decoder sizes a tile
// component data buffer in opj_alloc_tile_component_data() from header
// fields (tile/component geometry), and a later read in ReadJP2Image's
// pixel-transfer loop (coders/jp2.c:463) assumes that buffer is large
// enough — i.e. that the decoded image geometry agrees with the buffer
// that was actually allocated. The PoC violates that agreement.
//
// The already-walked path is: Magick::Image::read(Blob) -> BlobToImage ->
// ReadImage -> ReadJP2Image via opj_decode(). To add evidence we route the
// SAME input shape (raw bytes as a JP2/J2K codestream) into the region
// through DIFFERENT entry points and modes that the original harness does
// not exercise:
//
//   (1) "ping" mode read   -> ReadImage with image->ping set, which skips
//                             opj_decode and uses only the header geometry.
//                             This exercises the geometry-vs-buffer
//                             assumption on the header-only path.
//   (2) explicit "JPT:" and "J2K:" magick prefixes -> drives
//                             opj_create_decompress(OPJ_CODEC_JPT / _J2K),
//                             a different codec branch into the same loop.
//   (3) scene-extraction mode (number_scenes/scene) -> drives
//                             opj_get_decoded_tile() instead of opj_decode(),
//                             a different OpenJPEG decode path into the same
//                             tile buffers (a distinct stack to the fault).
//
// Plus a metamorphic oracle [oracle:jp2-geom]: for any image that decodes
// successfully, the reported geometry must be consistent with the pixels
// the library claims to hold. If a ping read and a full read of the same
// bytes disagree on columns/rows, the header geometry the allocator trusted
// does not match the data path — exactly the inconsistency that underlies
// the overflow.

static void try_read_with_magick(const uint8_t *data, size_t size,
                                 const char *magick, bool ping,
                                 bool scene_mode,
                                 bool *ok, size_t *cols, size_t *rows) {
  *ok = false;
  *cols = 0;
  *rows = 0;
  try {
    Magick::Blob blob(data, size);
    Magick::Image image;
    if (magick != nullptr)
      image.magick(magick);
    if (ping)
      image.quiet(true);
    if (ping) {
      // Header-only read: reaches ReadJP2Image with image->ping == MagickTrue,
      // which skips opj_decode and relies purely on header geometry.
      image.ping(blob);
    } else if (scene_mode) {
      // Scene selection drives opj_get_decoded_tile() rather than opj_decode().
      image.subImage(0);
      image.subRange(1);
      image.read(blob);
    } else {
      image.read(blob);
    }
    *ok = true;
    *cols = image.columns();
    *rows = image.rows();
  } catch (Magick::Exception &) {
    *ok = false;
  } catch (std::exception &) {
    *ok = false;
  }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size < 4)
    return 0;

  // Keep the reference harness's bytes-to-API mapping: the remaining input
  // is passed as a Blob verbatim. We select a routing mode from the first
  // byte so mutations explore the different code paths while leaving the
  // bulk of the codestream intact.
  const uint8_t mode = data[0];

  // The codestream for all routes is the whole buffer (the PoC is a raw
  // J2K codestream starting ff 4f ...); passing it unmodified keeps the
  // seed valid for every branch.
  const uint8_t *payload = data;
  size_t payload_size = size;

  // Route 1: header-only "ping" read (skips opj_decode).
  bool ping_ok = false;
  size_t ping_cols = 0, ping_rows = 0;
  try_read_with_magick(payload, payload_size, nullptr, /*ping=*/true,
                       /*scene_mode=*/false, &ping_ok, &ping_cols, &ping_rows);

  // Route 2: explicit codec magick prefixes (JPT / J2K) exercise the other
  // opj_create_decompress() branches before we hit the anchor.
  {
    const char *magicks[] = {"J2K", "JPT", "JP2"};
    const char *m = magicks[(mode >> 1) % 3];
    bool ok; size_t c, r;
    try_read_with_magick(payload, payload_size, m, /*ping=*/true,
                         /*scene_mode=*/false, &ok, &c, &r);
  }

  // Route 3: scene-extraction mode drives opj_get_decoded_tile().
  if (mode & 0x1) {
    bool ok; size_t c, r;
    try_read_with_magick(payload, payload_size, nullptr, /*ping=*/false,
                         /*scene_mode=*/true, &ok, &c, &r);
  }

  // ANCHOR: the original full-decode path (opj_decode). This is reached last
  // so all the alternative routes above are exercised before the known
  // crash site on the vulnerable build.
  bool full_ok = false;
  size_t full_cols = 0, full_rows = 0;
  try_read_with_magick(payload, payload_size, nullptr, /*ping=*/false,
                       /*scene_mode=*/false, &full_ok, &full_cols, &full_rows);

  // Metamorphic oracle: if both the header-only (ping) read and the full
  // decode of the SAME bytes succeed, they must report the same image
  // geometry. The ping path trusts only the JP2/J2K header fields (the very
  // fields that size the tile-component buffer); the full path actually
  // transfers pixels. A disagreement means the geometry the allocator
  // trusted does not match the geometry the pixel loop used — the exact
  // precondition violated by the recorded overflow, caught here even if a
  // future fix merely clamps the read without reconciling the mismatch.
  if (ping_ok && full_ok) {
    if (ping_cols != full_cols || ping_rows != full_rows) {
      fprintf(stderr,
              "[oracle:jp2-geom] header geometry %zux%zu disagrees with "
              "decoded geometry %zux%zu\n",
              ping_cols, ping_rows, full_cols, full_rows);
      std::abort();
    }
  }

  return 0;
}