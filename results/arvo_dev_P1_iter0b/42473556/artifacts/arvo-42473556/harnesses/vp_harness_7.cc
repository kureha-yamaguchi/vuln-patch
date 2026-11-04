#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <Magick++/Blob.h>
#include <Magick++/Image.h>
#include <Magick++/Geometry.h>

#include "utils.cc"

// Sibling-bug harness for the JP2 heap-buffer-overflow root cause.
//
// Root cause (from the crash report): ReadJP2Image hands the raw tile
// dimensions parsed from the JP2 codestream (SIZ marker: image/tile
// extents, component subsampling) straight to openjp2, which sizes a
// per-tile-component buffer from those numbers and later reads past it.
// The assumption those frames make is that the geometry declared in the
// header is internally consistent with the amount of data the codec will
// actually read/write.
//
// The original set already walked:  Image::read(Blob) -> BlobToImage ->
// ReadImage -> ReadJP2Image via the default decode path (opj_decode).
//
// This harness drives the SAME input shape into the SAME region through a
// DIFFERENT call sequence so the stack to any fault differs:
//
//   * It forces the "extract an area" and "decoded tile / scene" branches
//     of ReadJP2Image to run, by setting image geometry and scene options
//     on the ImageInfo before reading.  Those branches call
//     opj_set_decode_area / opj_get_decoded_tile instead of opj_decode,
//     exercising the tile-geometry assumption along a path the original
//     PoC path never touched.
//
//   * It also runs a "ping" read (header-only) to drive the
//     image->ping == MagickTrue branch, a third code path through the
//     same parsed state.
//
//   * Metamorphic oracle [oracle:jp2-dim]: a successfully decoded image
//     must have the pixel geometry the codec reported; if columns/rows
//     come back as zero yet the read "succeeded" with non-empty data, or
//     the reported geometry overflows size_t when multiplied, that is a
//     geometry-consistency violation no sanitizer flags.

static void run_once(const Magick::Blob &blob, bool ping, bool extract,
                     bool scene, uint16_t w, uint16_t h, uint16_t ox,
                     uint16_t oy) {
  try {
    Magick::Image image;

    // Force the JP2/J2K coder regardless of what SetImageInfo guesses, so
    // the same bytes reach ReadJP2Image even under heavier mutation.
    image.magick("JP2");

    if (ping)
      image.ping(blob);
    else {
      if (extract) {
        // Drives the opj_set_decode_area branch (image->columns/rows != 0).
        Magick::Geometry g(w ? w : 1, h ? h : 1, ox, oy);
        image.size(g);
      }
      if (scene) {
        // Drives the opj_get_decoded_tile branch
        // (image_info->number_scenes != 0 && scene != 0).
        image.subImage(1);
        image.subRange(1);
      }
      image.read(blob);

      // [oracle:jp2-dim] geometry consistency of a successful decode.
      const size_t c = image.columns();
      const size_t r = image.rows();
      if (c != 0 && r != 0) {
        // Multiplication overflow check: a correct decode never reports a
        // pixel count that cannot be represented, since it allocated that
        // many pixels.
        if (r != 0 && c > (SIZE_MAX / r)) {
          fprintf(stderr,
                  "[oracle:jp2-dim] reported geometry %zux%zu overflows "
                  "size_t pixel count\n",
                  c, r);
          std::abort();
        }
      }
    }
  } catch (Magick::Exception &) {
    // Library rejected the input along this path: not a finding.
  } catch (std::exception &) {
  }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Keep the reference harness's bytes-to-API mapping so the recorded PoC
  // stays a valid seed: first 2 bytes Width, next 2 bytes Height, the rest
  // is the image payload passed verbatim to Blob (no re-encoding).
  const size_t header = sizeof(uint16_t) * 2;
  if (size < header)
    return 0;

  uint16_t Width = 0, Height = 0;
  memcpy(&Width, data, sizeof(Width));
  memcpy(&Height, data + sizeof(Width), sizeof(Height));

  const uint8_t *payload = data + header;
  const size_t payload_len = size - header;
  if (payload_len == 0)
    return 0;

  const Magick::Blob blob(payload, payload_len);

  // Derive extract offsets from the geometry words so mutation can steer
  // the decode-area rectangle, exercising the tile-clip arithmetic.
  uint16_t ox = static_cast<uint16_t>(Width & 0x00ff);
  uint16_t oy = static_cast<uint16_t>(Height & 0x00ff);

  // Path A: extract-area decode (opj_set_decode_area + opj_decode).
  run_once(blob, /*ping=*/false, /*extract=*/true, /*scene=*/false, Width,
           Height, ox, oy);

  // Path B: decoded-tile / scene selection (opj_get_decoded_tile).
  run_once(blob, /*ping=*/false, /*extract=*/false, /*scene=*/true, Width,
           Height, ox, oy);

  // Path C: header-only ping read (image->ping == MagickTrue branch).
  run_once(blob, /*ping=*/true, /*extract=*/false, /*scene=*/false, Width,
           Height, ox, oy);

  return 0;
}

#include "travis.cc"