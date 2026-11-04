#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <Magick++/Blob.h>
#include <Magick++/Image.h>

#include "utils.cc"

// Sibling-bug probe for the JP2/OpenJPEG tile-decode heap-buffer-overflow.
//
// Root cause: ReadJP2Image reads an image header and trusts the
// dimensions/tile-component sizes reported by libopenjp2 before the actual
// sample data exists; OpenJPEG then allocates a tile-component buffer sized
// from those header fields and reads past it. The crash was originally found
// through Image::read(Blob) -> BlobToImage -> ReadImage -> ReadJP2Image,
// with image.read() run once and no explicit format forced.
//
// This harness keeps the PoC's bytes-to-API mapping (the trailing payload is
// handed verbatim to a Magick::Blob and Image::read) but diverges from the
// reference path in two ways that change the stack INTO the region and that
// let the fuzzer explore state the original path never sets:
//
//   1) It forces the subimage/scene selection (image_info->scene /
//      number_scenes) through ImageInfo, steering ReadJP2Image down the
//      opj_get_decoded_tile() branch instead of opj_decode() -- a different
//      call sequence into the same tile-decode region (different allocation
//      caller frame: opj_j2k_decode_tiles vs opj_j2k_decode_tile per tile).
//
//   2) It optionally forces the "JP2"/"J2K"/"JPT" magic and a ping read, so
//      the header-only path (image->ping) and the codec-selection branch are
//      exercised with the same bytes.
//
//   3) METAMORPHIC ORACLE [oracle:jp2-dims]: after a successful read, any
//      correct decoder must produce an image whose reported columns/rows are
//      consistent with the number of pixels actually materialised. If the
//      header-derived geometry (columns*rows) wildly disagrees with what a
//      second independent ping-only read reports for the SAME bytes, the
//      header geometry was fabricated -- the exact precondition the overflow
//      relies on. We flag that disagreement where no sanitizer would.

static void try_read(const uint8_t *payload, size_t plen,
                     const char *magick, unsigned scene, bool ping,
                     size_t *out_cols, size_t *out_rows, bool *ok) {
  *out_cols = 0;
  *out_rows = 0;
  *ok = false;
  try {
    Magick::Blob blob(payload, plen);
    Magick::Image image;
    if (magick != nullptr)
      image.magick(magick);
    if (scene != 0) {
      // Drive ReadJP2Image's opj_get_decoded_tile() branch.
      image.subImage(scene - 1);
      image.subRange(1);
    }
    if (ping) {
      image.ping(blob);
    } else {
      image.read(blob);
    }
    *out_cols = image.columns();
    *out_rows = image.rows();
    *ok = true;
  } catch (Magick::Exception &) {
    *ok = false;
  } catch (std::exception &) {
    *ok = false;
  }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Keep the reference harness's carving so the recorded PoC remains valid:
  // first 2 bytes -> Width, next 2 -> Height, remainder -> blob payload.
  // (We reuse Width/Height as mode selectors rather than crop geometry, so
  // the same byte layout steers a different path into the region.)
  const size_t kHeader = sizeof(uint16_t) + sizeof(uint16_t);
  if (size < kHeader + 4)
    return 0;

  uint16_t w;
  uint16_t h;
  memcpy(&w, data, sizeof(w));
  memcpy(&h, data + sizeof(w), sizeof(h));

  const uint8_t *payload = data + kHeader;
  size_t plen = size - kHeader;

  // Derive exploration knobs from the header words.
  unsigned scene = (w & 0x7) ;                 // 0 = whole-image decode path,
                                               // >0 = opj_get_decoded_tile path
  int magick_sel = (h & 0x3);
  const char *magick = nullptr;
  switch (magick_sel) {
    case 0: magick = nullptr; break;           // let SetImageInfo sniff it
    case 1: magick = "JP2"; break;
    case 2: magick = "J2K"; break;
    case 3: magick = "JPT"; break;
  }
  bool ping_first = (h & 0x4) != 0;

  // Primary drive: forced-scene / forced-magick read. This reaches
  // ReadJP2Image along a call sequence the original harness never used.
  size_t cols_full = 0, rows_full = 0;
  bool ok_full = false;
  try_read(payload, plen, magick, scene, ping_first,
           &cols_full, &rows_full, &ok_full);

  // Secondary drive: ping-only, no scene, no forced magick. This independently
  // extracts the header-advertised geometry for the SAME bytes.
  size_t cols_ping = 0, rows_ping = 0;
  bool ok_ping = false;
  try_read(payload, plen, nullptr, 0, true,
           &cols_ping, &rows_ping, &ok_ping);

  // METAMORPHIC ORACLE: two independent reads of identical bytes that both
  // succeed must agree on the image geometry. A JP2 header that reports one
  // size on the ping path and a different size on the full-decode path means
  // the geometry is being fabricated between header parse and sample
  // allocation -- the root-cause precondition of the tile-buffer overflow.
  if (ok_full && ok_ping && scene == 0 && !ping_first) {
    if (cols_full != 0 && rows_full != 0 &&
        cols_ping != 0 && rows_ping != 0) {
      if (cols_full != cols_ping || rows_full != rows_ping) {
        fprintf(stderr,
                "[oracle:jp2-dims] geometry disagreement between decode "
                "and ping for identical bytes: decode=%zux%zu ping=%zux%zu\n",
                cols_full, rows_full, cols_ping, rows_ping);
        std::abort();
      }
    }
  }

  return 0;
}

#include "travis.cc"