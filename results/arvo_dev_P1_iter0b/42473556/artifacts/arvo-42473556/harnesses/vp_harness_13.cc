#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <Magick++/Blob.h>
#include <Magick++/Image.h>
#include <Magick++/Geometry.h>

#include "utils.cc"

// Sibling-bug harness for the ReadJP2Image heap-buffer-overflow root cause.
//
// ROOT CAUSE (from the crash report): the JP2/J2K decoder sizes tile-component
// data buffers (opj_alloc_tile_component_data) from header-declared image/tile
// geometry, then ReadJP2Image reads pixels out of the decoded opj_image_t
// assuming its component dimensions agree with the ImageMagick image geometry.
// When the codestream's declared geometry and the actually-decoded tile data
// disagree, the reader walks off the allocation. The reported path drove this
// through the DEFAULT decode mode (opj_decode via image.read()).
//
// This harness keeps the SAME byte->Blob mapping that shaped the PoC, but
// routes the SAME input shape through DIFFERENT ReadJP2Image sub-paths that the
// original path did not exercise:
//
//   * image_info->ping == MagickTrue  -> the "ping" branch in ReadJP2Image
//     skips opj_decode entirely; a crash here is a different innermost frame.
//   * number_scenes/scene set         -> the opj_get_decoded_tile() branch
//     (single-tile decode) rather than opj_decode(); a different call into the
//     openjpeg tile machinery, a different stack to the same allocation.
//   * a forced extract geometry        -> exercises opj_set_decode_area(), a
//     path the generic harness never reaches.
//
// It also adds a metamorphic/consistency oracle: ping-reading an image must not
// yield larger declared dimensions than a full read of the same bytes (ping is
// a header-only subset of the full decode). A divergence that makes ping report
// MORE pixels than the full decoder allocated for is exactly the geometry-lie
// that underlies the overflow, and no sanitizer flags it unless the overread
// actually happens.

static void drive(const Magick::Blob &blob, int mode) {
  try {
    Magick::Image image;
    switch (mode) {
      case 0: {
        // Ping branch: header only, skips opj_decode.
        image.ping(blob);
        break;
      }
      case 1: {
        // Full read then crop (original-ish shape, different post-op).
        image.read(blob);
        (void) image.columns();
        (void) image.rows();
        break;
      }
      case 2: {
        // Single-scene / tile decode branch via subimage selection.
        image.subImage(0);
        image.subRange(1);
        image.read(blob);
        break;
      }
      case 3: {
        // Force an extract geometry so ReadJP2Image enters opj_set_decode_area.
        image.size(Magick::Geometry(7, 7));
        image.read(blob);
        break;
      }
      default:
        image.read(blob);
        break;
    }
  } catch (Magick::Exception &) {
    // Library-rejected input: nothing to assert.
  } catch (std::exception &) {
  }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Keep the reference harness's byte->Blob mapping so the recorded PoC stays a
  // valid seed: the first 4 bytes are consumed as (Width, Height) selectors and
  // the remainder is the image payload.
  const size_t header = sizeof(uint16_t) + sizeof(uint16_t);
  if (size < header)
    return 0;

  uint16_t a, b;
  memcpy(&a, data, sizeof(a));
  memcpy(&b, data + sizeof(a), sizeof(b));

  const uint8_t *payload = data + header;
  size_t payload_size = size - header;
  if (payload_size == 0)
    return 0;

  const Magick::Blob blob(payload, payload_size);

  // Use the selector bytes to pick which ReadJP2Image sub-path to drive into,
  // so mutations of the PoC explore the ping / tile-decode / extract branches
  // rather than only the default opj_decode branch that was already found.
  int mode = (int)((a ^ b) & 0x3);
  drive(blob, mode);

  // Metamorphic consistency oracle: ping (header-only) must never claim a
  // larger canvas than a full decode of the identical bytes. If it does, the
  // declared geometry the allocator trusts is larger than what is actually
  // decodable -- the precise mismatch behind the tile-component overread.
  size_t ping_cols = 0, ping_rows = 0;
  bool have_ping = false;
  try {
    Magick::Image p;
    p.ping(blob);
    ping_cols = p.columns();
    ping_rows = p.rows();
    have_ping = true;
  } catch (...) {
    have_ping = false;
  }

  if (have_ping && (ping_cols != 0) && (ping_rows != 0)) {
    size_t full_cols = 0, full_rows = 0;
    bool have_full = false;
    try {
      Magick::Image f;
      f.read(blob);
      full_cols = f.columns();
      full_rows = f.rows();
      have_full = true;
    } catch (...) {
      have_full = false;
    }

    if (have_full && (full_cols != 0) && (full_rows != 0)) {
      // Any correct implementation reports the same canvas for ping vs full
      // read; the full read must at least cover what ping promised.
      if (ping_cols > full_cols || ping_rows > full_rows) {
        fprintf(stderr,
                "[oracle:jp2-geometry-shrink] ping=%zux%zu full=%zux%zu "
                "(header promised more pixels than full decode produced)\n",
                ping_cols, ping_rows, full_cols, full_rows);
        std::abort();
      }
    }
  }

  return 0;
}

#include "travis.cc"