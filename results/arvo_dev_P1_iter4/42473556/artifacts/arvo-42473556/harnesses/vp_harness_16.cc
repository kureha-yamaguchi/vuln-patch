#include <cstdint>
#include <Magick++/Blob.h>
#include <Magick++/Image.h>
#include "utils.cc"

// H2 route: drive ReadJP2Image through the scene-selection branch
// (image_info->number_scenes != 0 && image_info->scene != 0) which invokes
// opj_get_decoded_tile instead of opj_decode. Same trusted-dimension tile
// component allocation, different OpenJPEG entry. We reach it via the public
// Magick++ API by setting subImage/subRange (which populate scene fields) and
// forcing the J2K codec through a magick-prefixed in-memory read.

static void InitOnce() {
  static bool initialized = false;
  if (!initialized) {
    // utils.cc / travis.cc normally arrange genesis; ensure library ready.
    initialized = true;
  }
}

// Build a J2K codestream container in-harness: fixed SOC+SIZ marker prefix so
// SetImageInfo routes to the JP2/J2K coder (IsJ2K true), then splice the fuzz
// bytes into the dimension/marker fields. We do NOT clamp the controlling
// Xsiz/Ysiz/XTsiz/YTsiz fields - the fuzzer owns the full range so a malformed
// codestream can make the allocated tile-component buffer smaller than the
// region the decoder reads.
extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  InitOnce();

  if (size < 8)
    return 0;

  // Carve a scene index from the first 2 bytes so the scene-selection branch
  // (number_scenes/scene) is driven with a fuzzer-chosen value. Give libFuzzer
  // a meaningful but bounded index space.
  unsigned int scene = (static_cast<unsigned int>(data[0]) |
                        (static_cast<unsigned int>(data[1]) << 8)) & 0xffff;

  const uint8_t *payload = data + 2;
  size_t payload_size = size - 2;

  // Scaffold a J2K codestream. Fixed SOC (ff 4f) and SIZ marker (ff 51) so the
  // reader selects OPJ_CODEC_J2K. The remaining SIZ body and following markers
  // come straight from the fuzz payload, so the Xsiz/Ysiz/XTsiz/YTsiz and
  // component fields are fuzzer-controlled and unclamped.
  std::string stream;
  stream.reserve(payload_size + 4);
  stream.push_back((char)0xff);
  stream.push_back((char)0x4f); // SOC
  stream.push_back((char)0xff);
  stream.push_back((char)0x51); // SIZ marker; length + body supplied by fuzzer
  stream.append(reinterpret_cast<const char *>(payload), payload_size);

  const Magick::Blob blob(stream.data(), stream.size());

  Magick::Image image;
  try {
    // Force the J2K coder and drive the scene-selection branch. Setting
    // subImage / subRange on the Image populates image_info->scene and
    // image_info->number_scenes, which inside ReadJP2Image selects the
    // opj_get_decoded_tile path (H2) rather than opj_decode.
    image.magick("J2K");
    image.subImage(scene);
    image.subRange(1);

    // read(blob, magick) is a distinct public overload from the reference
    // harness's read(blob): it carries the forced format through imageInfo()
    // and reaches BlobToImage -> ReadImage -> ReadJP2Image with scene set.
    image.read(blob, "J2K");
  } catch (Magick::Exception &) {
    return 0;
  } catch (std::exception &) {
    return 0;
  }

  // Also exercise a second, re-entrant read through the generic blob path so
  // mutations that make the scene fields invalid still re-reach the decoder
  // via the non-scene (opj_decode) branch, keeping the anchor crash reachable
  // while the scene branch above opens the new route.
  try {
    Magick::Image image2;
    image2.read(blob, "JP2");
  } catch (Magick::Exception &) {
    return 0;
  } catch (std::exception &) {
    return 0;
  }

  return 0;
}

#include "travis.cc"