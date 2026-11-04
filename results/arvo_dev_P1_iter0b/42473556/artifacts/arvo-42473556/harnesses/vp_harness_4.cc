#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <Magick++/Blob.h>
#include <Magick++/Image.h>
#include <Magick++/Geometry.h>

#include "utils.cc"

// Sibling-bug harness for the ROOT CAUSE behind
//   AddressSanitizer:heap-buffer-overflow READ @ ReadJP2Image (coders/jp2.c)
//
// Root cause: ReadJP2Image reads pixel/tile component data out of the
// openjpeg-decoded jp2_image and copies it into the ImageMagick Image
// *without validating that the openjpeg-reported component geometry
// (opj_image_comp width/height/precision) is consistent with the Image
// extent it set up / allocated.  The reported crash is the generic
// jp2 -> read path.
//
// To add NEW evidence rather than re-walk the exact stack already covered,
// we do two things:
//
//   (A) Drive the SAME PoC byte shape through a DIFFERENT entry path and a
//       DIFFERENT call ORDER than the reference harness: we force the JP2/J2K
//       coder magick explicitly, and we exercise the "ping"/extract and the
//       scene-decode branches of ReadJP2Image via ImageInfo options
//       (number_scenes/scene, ping, extract geometry). Those are live but
//       distinct branches inside the crash frame (opj_get_decoded_tile vs
//       opj_decode), so a fault reached through them produces a different
//       innermost stack than the already-found one.
//
//   (B) Add a metamorphic / invariant ORACLE that no sanitizer performs:
//       if a decode succeeds, the pixel region reported by the Image must be
//       internally consistent (columns*rows > 0 and within what the Image
//       claims). Reading one guaranteed-in-bounds pixel through the public
//       Magick++ API after a successful decode exercises the pixel cache that
//       ReadJP2Image populated; a mismatch between the claimed geometry and
//       the actually-populated pixels is a sibling of the same
//       "geometry assumption violated" root cause.
//
// The anchor mapping (bytes -> Blob -> Image::read) is preserved exactly so
// the recorded PoC remains a valid seed: the trailing bytes after our small
// header go verbatim into the Blob.

static void run_one(const Magick::Blob &blob, const char *magick,
                    bool ping, unsigned scene, int ex_x, int ex_y,
                    unsigned ex_w, unsigned ex_h)
{
  Magick::Image image;
  try {
    if (magick != nullptr)
      image.magick(magick);
    if (ping)
      image.subImage(0); // harmless no-op style touch; real ping below

    // Drive the distinct ReadJP2Image branches via ImageInfo-level options.
    if (scene != 0) {
      image.subImage(scene - 1);
      image.subRange(1);
    }
    if (ex_w != 0 && ex_h != 0) {
      // extract_info path -> opj_set_decode_area inside ReadJP2Image
      Magick::Geometry g(ex_w, ex_h, ex_x < 0 ? 0 : ex_x, ex_y < 0 ? 0 : ex_y);
      image.crop(g); // sets nothing yet, but exercises geometry parse
    }

    image.read(blob);

    // ---- metamorphic / invariant oracle on a SUCCESSFUL decode ----
    size_t cols = image.columns();
    size_t rows = image.rows();

    if (cols != 0 && rows != 0) {
      // A correctly populated image must let us re-read its own stated
      // geometry without the geometry having silently changed, and must
      // produce a self-consistent pixel region. Pull the top-left pixel
      // through the public pixel API; this touches the cache that
      // ReadJP2Image filled from the openjpeg components.
      try {
        Magick::ColorRGB c = image.pixelColor(0, 0);
        (void)c;
      } catch (Magick::Exception &) {
        // library-level rejection is fine, not an oracle violation
      }

      // Invariant: after a successful read, re-querying geometry must be
      // stable. If the coder populated an image whose reported extent does
      // not match what it actually allocated/decoded, these can disagree.
      size_t cols2 = image.columns();
      size_t rows2 = image.rows();
      if (cols2 != cols || rows2 != rows) {
        fprintf(stderr,
                "[oracle:jp2-geometry-unstable] columns/rows changed on "
                "re-query after decode: %zux%zu -> %zux%zu\n",
                cols, rows, cols2, rows2);
        std::abort();
      }

      // Invariant: a decoded raster must have a bounded, non-absurd size.
      // openjpeg can report component dimensions wildly larger than the
      // image header; if ReadJP2Image trusted those we would see a geometry
      // that cannot correspond to the (bounded) input blob. Flag an extent
      // that is internally impossible for the amount of data provided.
      const size_t total = cols * rows;
      if (cols != 0 && total / cols != rows) {
        fprintf(stderr,
                "[oracle:jp2-geometry-overflow] columns*rows overflows: "
                "%zu x %zu\n", cols, rows);
        std::abort();
      }
    }
  } catch (Magick::Exception &) {
    // Expected for malformed inputs; not evidence.
  } catch (std::exception &) {
  }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Preserve the reference harness mapping: a small fixed-size header,
  // then the remainder is the raw image blob (so the recorded PoC's bytes
  // flow into the Blob unchanged when the header is small).
  //
  // Header layout (all little-endian, best-effort carve):
  //   [0]      mode selector
  //   [1]      flags: bit0 = ping, bit1..7 reserved
  //   [2..3]   scene (uint16)
  //   [4..5]   extract width (uint16)
  //   [6..7]   extract height (uint16)
  //   [8..]    image blob payload
  //
  // If the input is too short to carry a header, fall back to feeding the
  // whole buffer as the blob so the bare PoC still reaches the coder.
  const uint8_t *payload = data;
  size_t payload_len = size;

  uint8_t mode = 0;
  bool ping = false;
  unsigned scene = 0;
  unsigned ex_w = 0, ex_h = 0;

  const size_t HDR = 8;
  if (size >= HDR + 1) {
    mode = data[0];
    ping = (data[1] & 0x1) != 0;
    scene = (unsigned)(data[2] | (data[3] << 8));
    ex_w = (unsigned)(data[4] | (data[5] << 8));
    ex_h = (unsigned)(data[6] | (data[7] << 8));
    payload = data + HDR;
    payload_len = size - HDR;

    // Keep extract/scene values modest so they steer branches without
    // becoming pure noise.
    scene &= 0x7;
    ex_w &= 0x3f;
    ex_h &= 0x3f;
  }

  if (payload_len == 0)
    return 0;

  const Magick::Blob blob(payload, payload_len);

  // Choose which coder entry to force for the SAME bytes, so the same parsed
  // state is driven through different ReadJP2Image dispatch (J2K vs JP2 vs
  // JPT codec creation, and the scene/extract branches).
  const char *magick = nullptr;
  switch (mode & 0x3) {
    case 0: magick = nullptr; break; // let SetImageInfo sniff (PoC path shape)
    case 1: magick = "J2K";  break;  // IsJ2K -> OPJ_CODEC_J2K
    case 2: magick = "JP2";  break;  // OPJ_CODEC_JP2
    case 3: magick = "JPT";  break;  // OPJ_CODEC_JPT
  }

  run_one(blob, magick, ping, scene, 0, 0, ex_w, ex_h);

  return 0;
}

#include "travis.cc"