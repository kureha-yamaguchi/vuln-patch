#include <cstdint>
#include <Magick++/Blob.h>
#include <Magick++/Image.h>
#include "utils.cc"

// H2: drive the JP2/J2K decoder through the single-tile decode path
// (opj_get_decoded_tile) by setting scene/number_scenes on the ImageInfo
// before read, instead of the opj_decode path the recorded PoC takes.
//
// New route: this harness calls Magick::Image::subImage / subRange (which
// set image_info->scene and image_info->number_scenes) and the public
// Magick::Image::ping accessor — none of which the accepted harnesses call.
// These configure ReadJP2Image to take the
//   if ((image_info->number_scenes != 0) && (image_info->scene != 0))
//     jp2_status=opj_get_decoded_tile(...)
// branch, reaching opj_tcd_decode_tile through opj_get_decoded_tile rather
// than opj_decode -> opj_j2k_decode_tiles. Same under-sized tile component
// allocation, different OpenJPEG entry.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Carve a scene selector and a reduce factor from the first bytes, then
  // hand the remaining bytes to the decoder unchanged (same bytes-to-API
  // mapping as the reference harness: raw blob, no re-encoding).
  if (size < 4) {
    return 0;
  }

  // Scene index the fuzzer owns completely (1..65535, never clamped to a
  // "safe" value) -- this selects which tile opj_get_decoded_tile decodes.
  const unsigned int scene =
      (static_cast<unsigned int>(data[0]) |
       (static_cast<unsigned int>(data[1]) << 8));

  // Reduce factor / quality layer selectors the fuzzer owns, passed via
  // image options the JP2 reader honours (jp2:reduce-factor).
  const unsigned int reduce = data[2] & 0x0f;

  const uint8_t *payload = data + 4;
  const size_t payload_size = size - 4;
  if (payload_size == 0) {
    return 0;
  }

  const Magick::Blob blob(payload, payload_size);

  Magick::Image image;
  try {
    // Force the J2K codec branch regardless of what SetImageInfo guesses:
    // the raw-codestream PoC starts ff 4f (SOC) and IsJ2K() keys on that,
    // but declaring the magick makes the route deterministic for mutated
    // inputs that lose the leading bytes.
    image.magick("J2K");

    // Configure the single-tile decode mode. subImage()/subRange() are the
    // public Magick++ accessors that set image_info->scene and
    // image_info->number_scenes, which is exactly what flips ReadJP2Image
    // onto the opj_get_decoded_tile path. These are NOT called by any
    // accepted harness.
    image.subImage(scene);
    image.subRange(1);

    // Request a reduce factor through the option the JP2 reader reads back
    // via GetImageOption(image_info,"jp2:reduce-factor"); this changes the
    // trusted tile-component dimensions used for allocation.
    char reduce_str[8];
    reduce_str[0] = static_cast<char>('0' + (reduce % 10));
    reduce_str[1] = '\0';
    image.defineValue("jp2", "reduce-factor", reduce_str);

    // Make sure we are NOT in ping mode so the decode actually runs the
    // tile decode (ping would skip opj_decode / opj_get_decoded_tile).
    image.ping(false);

    // Anchor: drive the same bytes into the JP2/J2K decoder, now via the
    // single-tile (scene-selected) path.
    image.read(blob);
  } catch (Magick::Exception &) {
    return 0;
  } catch (std::exception &) {
    return 0;
  }

  return 0;
}

#include "travis.cc"