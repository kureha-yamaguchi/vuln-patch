#include <cstdint>

#include <Magick++/Blob.h>
#include <Magick++/Image.h>

#include "utils.cc"

// H1 route: drive the JP2/J2K codestream through the tile-decode branch of
// ReadJP2Image (opj_get_decoded_tile), which is only taken when the ImageInfo
// has number_scenes != 0 && scene != 0. The accepted harnesses all go through
// the opj_decode path (plain read / crop). Here we open a different public
// entry point into the same region: Magick::Image::subImage()/subRange() set
// image_info->scene and image_info->number_scenes, selecting the tile-decode
// branch. We also drive the codestream in as raw J2K ("J2K:" magic) so the
// coder goes straight to ReadJP2Image's J2K branch rather than the JP2 box
// parser, and we let the fuzzer own the SIZ subsampling / tile bytes.
//
// The same comps[i].data index arithmetic is reached through
// opj_get_decoded_tile, which produces a tile-sized component buffer with its
// own geometry; the columns/rows-based index overflows exactly as in the PoC
// but via a decode entry the fix to opj_decode may not cover.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Need at least a couple of bytes to carve the scene selector.
  if (size < 3) {
    return 0;
  }

  // Carve the tile/scene selector from the fuzz bytes. Give libFuzzer the full
  // range for the selected tile index so it can probe tile buffers of any
  // geometry against the columns/rows index arithmetic. Do NOT clamp to a
  // "safe" value.
  const unsigned int scene_sel =
      static_cast<unsigned int>(data[0]) |
      (static_cast<unsigned int>(data[1]) << 8);

  // Remaining bytes are the J2K codestream payload. The recorded PoC begins
  // with the raw J2K SOC/SIZ markers (ff 4f ff 51 ...); by forcing the "J2K"
  // format on the Blob/Image we start inside the right dialect and the fuzzer
  // can mutate the SIZ subsampling and tile-size fields directly.
  const uint8_t *payload = data + 2;
  const size_t payload_size = size - 2;
  if (payload_size == 0) {
    return 0;
  }

  const Magick::Blob blob(payload, payload_size);

  Magick::Image image;
  try {
    // Force the raw J2K coder so ReadJP2Image's IsJ2K branch is taken.
    image.magick("J2K");

    // Select the tile-decode branch inside ReadJP2Image:
    //   (image_info->number_scenes != 0) && (image_info->scene != 0)
    // subRange(start, length) sets scene and number_scenes on the ImageInfo.
    // scene must be >= 1 for the branch (coder uses scene-1 as the tile index).
    const size_t start = static_cast<size_t>(scene_sel) + 1;
    image.subImage(start);
    image.subRange(1);

    // Drive the J2K codestream through the tile-decode entry point.
    image.read(blob);

    // If decode somehow succeeded, exercise the pixel region too so a
    // geometry-mismatch that didn't overflow on read still gets walked.
    (void) image.columns();
    (void) image.rows();
  } catch (Magick::Exception &) {
    return 0;
  } catch (std::exception &) {
    return 0;
  }
  return 0;
}

#include "travis.cc"