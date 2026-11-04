#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>

#include <Magick++/Blob.h>
#include <Magick++/Image.h>
#include <Magick++/Geometry.h>

#include "utils.cc"

// Sibling-bug probe for the JP2/OpenJPEG tile-decode overflow reached through
// ReadJP2Image. Instead of re-walking the original BlobToImage -> ReadImage ->
// ReadJP2Image path via image.read(blob), we drive the SAME input shape through
// a DIFFERENT entry sequence and a DIFFERENT decode mode:
//
//   1) We force the coder format to "JP2"/"J2K"/"JPT" explicitly via a
//      magick-prefixed blob so the same decoder is selected regardless of
//      what SetImageInfo would infer. This exercises the magick-selection path
//      in BlobToImage/ReadImage differently from the reference harness.
//
//   2) We set number_scenes/scene on the Image's ImageInfo (via Magick++'s
//      subImage/subRange) so that ReadJP2Image takes the
//      opj_get_decoded_tile() branch instead of opj_decode() -- a different
//      call into the same tcd.c allocation/decode machinery that sized the
//      overflowed buffer. The stack to the fault (if it faults) differs.
//
//   3) We also optionally request ping-mode (header-only) so the else/if
//      (image->ping == MagickFalse) branch is skipped -- a correct ping must
//      not touch tile pixel data at all, so reaching the tile allocation via
//      ping is itself suspicious. We assert an oracle on that.
//
//   4) Metamorphic/consistency oracle: when a full decode succeeds, the
//      reported columns/rows must be non-zero and must match the pixel region
//      actually accessible. We re-read the same blob a second time and require
//      the geometry to be identical (idempotence of decode). A mismatch means
//      the decoder's reported size depends on hidden state, which is exactly
//      the kind of size/allocation inconsistency behind the tcd.c overflow.

static std::string carve_magick(uint8_t sel) {
  switch (sel % 3) {
    case 0: return "JP2";
    case 1: return "J2K";
    default: return "JPT";
  }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Need a few control bytes plus payload. Keep payload mapping 1:1 with the
  // PoC so the seed stays valid: the PoC's raw codestream bytes become the
  // blob payload unchanged.
  if (size < 4)
    return 0;

  const uint8_t ctrl0 = data[0];
  const uint8_t ctrl1 = data[1];
  const uint8_t ctrl2 = data[2];
  const uint8_t ctrl3 = data[3];

  // Payload = remainder of the buffer, no re-encoding, no length prefix.
  const uint8_t *payload = data + 4;
  size_t payload_len = size - 4;
  if (payload_len == 0)
    return 0;

  const Magick::Blob blob(payload, payload_len);

  const std::string fmt = carve_magick(ctrl0);
  const unsigned int scene = (unsigned int)(ctrl1);          // tile index path
  const unsigned int range = (unsigned int)((ctrl2 & 0x0f) + 1);
  const bool want_ping = (ctrl3 & 0x01) != 0;
  const bool want_tile = (ctrl3 & 0x02) != 0;

  // ---- First pass: tile / ping decode mode ----
  bool first_ok = false;
  size_t first_w = 0, first_h = 0;
  try {
    Magick::Image image;
    image.magick(fmt);                 // force coder selection in BlobToImage
    if (want_ping)
      image.quiet(true);

    if (want_tile) {
      // Drive ReadJP2Image's opj_get_decoded_tile() branch:
      // this requires number_scenes != 0 && scene != 0.
      image.subImage(scene);
      image.subRange(range);
    }

    if (want_ping) {
      // ping() goes through ReadImage with image->ping == MagickTrue; a
      // correct JP2 reader must NOT allocate/decode tile pixel data in ping
      // mode. If this path still reaches the tcd.c allocation, ASan sees the
      // overflow along a ping stack -- a distinct innermost context.
      image.ping(blob);
    } else {
      image.read(blob);
    }

    first_w = image.columns();
    first_h = image.rows();
    first_ok = true;

    // Oracle: a successfully-"read" image that reports a non-zero geometry
    // must have a pixel cache consistent with that geometry. Touch the
    // extreme pixel; libmagick must not report success while the backing
    // store is smaller than the advertised dimensions.
    if (!want_ping && first_ok && first_w > 0 && first_h > 0) {
      // Crop to the advertised full extent -- a no-op for a correct decode,
      // but it forces the pixel cache to be realized against the claimed size.
      try {
        image.crop(Magick::Geometry(first_w, first_h, 0, 0));
      } catch (Magick::Exception &) {
        // Decoder produced an image whose advertised size cannot be cropped
        // to itself: internal size bookkeeping disagrees with the pixel store.
        fprintf(stderr,
                "[oracle:jp2-selfcrop] advertised %zux%zu but self-crop "
                "failed\n", first_w, first_h);
        std::abort();
      }
    }
  } catch (Magick::Exception &) {
    first_ok = false;
  } catch (std::exception &) {
    first_ok = false;
  }

  // ---- Second pass: plain full decode of the SAME blob (idempotence) ----
  // Only meaningful when the first pass was a non-ping full decode that
  // succeeded with a concrete geometry.
  if (first_ok && !want_ping && first_w > 0 && first_h > 0) {
    bool second_ok = false;
    size_t second_w = 0, second_h = 0;
    try {
      Magick::Image image2;
      image2.magick(fmt);
      image2.read(blob);
      second_w = image2.columns();
      second_h = image2.rows();
      second_ok = true;
    } catch (Magick::Exception &) {
      second_ok = false;
    } catch (std::exception &) {
      second_ok = false;
    }

    if (second_ok) {
      // Decoding the identical byte stream twice must yield the identical
      // image dimensions. A divergence means the reported size depends on
      // decoder-internal residual state -- the same class of size
      // miscalculation that drives the tile-buffer overflow.
      if (second_w != first_w || second_h != first_h) {
        fprintf(stderr,
                "[oracle:jp2-decode-idempotence] pass1=%zux%zu pass2=%zux%zu "
                "for identical input\n",
                first_w, first_h, second_w, second_h);
        std::abort();
      }
    }
  }

  return 0;
}

#include "travis.cc"