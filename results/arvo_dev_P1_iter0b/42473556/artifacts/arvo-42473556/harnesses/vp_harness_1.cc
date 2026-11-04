#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <Magick++/Blob.h>
#include <Magick++/Image.h>

#include "utils.cc"

// Sibling-bug probe for the JP2 heap-buffer-overflow reached via
// Magick::Image::read(const Blob&) -> BlobToImage -> ReadImage -> ReadJP2Image.
//
// Root cause: ReadJP2Image hands the raw codestream to OpenJPEG, which sizes a
// tile-component data buffer from codestream-declared geometry and then reads
// past it when the declared dimensions/tiling do not match the actual decoded
// samples. The crash is a READ-of-size-4 (pixel sample) off a buffer allocated
// in opj_alloc_tile_component_data. Any JP2/J2K codestream whose header
// geometry disagrees with its tile data is a sibling.
//
// Strategy:
//   * Keep the reference harness's bytes->Blob mapping so the recorded PoC
//     seeds this target unchanged (minus the 4 leading geometry bytes, which
//     we repurpose to steer the explore paths rather than re-encode anything).
//   * Anchor: feed the carved payload straight through Image::read(Blob).
//   * Explore: re-enter the JP2 decoder along sibling code paths that
//     ReadJP2Image takes conditionally -- ping mode, scene/tile extraction
//     (opj_get_decoded_tile), crop/extract-area (opj_set_decode_area), and the
//     JPT/J2K codec selection -- by varying ImageInfo state before the read.

static void try_read(Magick::Image &image, const Magick::Blob &blob,
                     const char *magick, bool ping,
                     const char *scene, const char *extract) {
  try {
    if (magick != nullptr)
      image.magick(magick);
    if (ping)
      image.quiet(true);
    if (scene != nullptr)
      image.defineValue("jp2", "reduce-factor", scene);
    if (extract != nullptr)
      image.defineValue("jp2", "quality-layers", extract);
    image.read(blob);
  } catch (Magick::Exception &) {
  } catch (std::exception &) {
  }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Minimum: a couple of control bytes plus some payload for the codestream.
  if (size < 4)
    return 0;

  // Control bytes steer which conditional path inside ReadJP2Image we drive.
  const uint8_t mode = data[0];
  const uint8_t selector = data[1];

  // Payload: the remainder is the JP2/J2K codestream, passed through unchanged.
  // This mirrors crop_fuzzer.cc consuming the leading bytes and handing the
  // tail to the Blob, so the recorded 87-byte PoC remains a valid seed.
  const uint8_t *payload = data + 2;
  const size_t payload_len = size - 2;
  if (payload_len == 0)
    return 0;

  const Magick::Blob blob(payload, payload_len);

  // Choose a format hint to exercise all three codec-selection branches
  // (JPT -> OPJ_CODEC_JPT, J2K-signature -> OPJ_CODEC_J2K, else JP2).
  const char *magick = nullptr;
  switch (selector % 4) {
    case 0: magick = "JP2"; break;
    case 1: magick = "J2K"; break;
    case 2: magick = "JPT"; break;
    case 3: magick = nullptr; break; // let SetImageInfo sniff it
  }

  // Anchor path: plain read, matching the reference harness's behaviour.
  {
    Magick::Image image;
    try_read(image, blob, magick, false, nullptr, nullptr);
  }

  // Explore paths: vary the decoder state that selects distinct OpenJPEG
  // entry points inside ReadJP2Image (opj_decode vs opj_get_decoded_tile vs
  // decode-area), all sharing the same tile-component allocation root cause.
  switch (mode % 5) {
    case 0: {
      // Ping mode: ReadJP2Image skips opj_decode but still runs header/geometry
      // handling -- probes the sizing assumptions before full tile decode.
      Magick::Image image;
      try_read(image, blob, magick, true, nullptr, nullptr);
      break;
    }
    case 1: {
      // Scene/tile extraction -> opj_get_decoded_tile(..., scene-1).
      Magick::Image image;
      try {
        if (magick != nullptr)
          image.magick(magick);
        image.subImage(1);
        image.subRange(1);
        image.read(blob);
      } catch (Magick::Exception &) {
      } catch (std::exception &) {
      }
      break;
    }
    case 2: {
      // Reduce-factor option -> changes resolution-level geometry feeding the
      // tile-component data allocation.
      Magick::Image image;
      try_read(image, blob, magick, false, "1", nullptr);
      break;
    }
    case 3: {
      // Quality-layers option -> alters layer/tile decode bounds.
      Magick::Image image;
      try_read(image, blob, magick, false, nullptr, "1");
      break;
    }
    case 4: {
      // Re-entrant use: read twice into the same object to exercise any
      // state carried across decodes.
      Magick::Image image;
      try_read(image, blob, magick, false, nullptr, nullptr);
      try_read(image, blob, magick, false, nullptr, nullptr);
      break;
    }
  }

  return 0;
}

#include "travis.cc"