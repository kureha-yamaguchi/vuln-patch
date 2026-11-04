#include <cstdint>

#include <Magick++/Blob.h>
#include <Magick++/Image.h>

#include "utils.cc"

// H2: drive the JP2/J2K decode through the per-tile selection branch
// (image_info->number_scenes != 0 && image_info->scene != 0) which makes
// ReadJP2Image take the opj_get_decoded_tile() path instead of opj_decode().
// Route in via Magick::Image::read(Blob) + a scene-selecting read filename,
// a public entry point not exercised by the existing set.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Need a few bytes to carve the scene index plus some codestream payload.
  if (size < 4) {
    return 0;
  }

  // Carve a scene index from the first two bytes. Give the fuzzer the full
  // range (do not clamp to "safe" values) so the scene/number_scenes fields
  // that feed opj_get_decoded_tile's tile index are attacker-controlled.
  uint16_t raw_scene = static_cast<uint16_t>(data[0] | (data[1] << 8));
  const uint8_t *payload = data + 2;
  size_t payload_size = size - 2;

  // Build the J2K dialect container in the harness: keep the SOC+SIZ marker
  // magic fixed (ff 4f ff 51) so the library selects OPJ_CODEC_J2K via IsJ2K,
  // then splice the fuzz bytes into the remaining SIZ/COD/SOT fields.
  static const uint8_t kJ2KMagic[4] = {0xff, 0x4f, 0xff, 0x51};

  size_t total = sizeof(kJ2KMagic);
  bool have_magic_already =
      (payload_size >= 4 && payload[0] == 0xff && payload[1] == 0x4f &&
       payload[2] == 0xff && payload[3] == 0x51);

  // If the mutated payload already carries the J2K magic (e.g. the raw PoC
  // after its 2-byte prefix is stripped), pass it straight through so the
  // recorded PoC remains a valid seed. Otherwise prepend the fixed magic.
  Magick::Blob blob;
  if (have_magic_already) {
    blob.update(payload, payload_size);
  } else {
    size_t buf_len = sizeof(kJ2KMagic) + payload_size;
    unsigned char *buf = static_cast<unsigned char *>(malloc(buf_len));
    if (buf == nullptr) {
      return 0;
    }
    memcpy(buf, kJ2KMagic, sizeof(kJ2KMagic));
    memcpy(buf + sizeof(kJ2KMagic), payload, payload_size);
    blob.update(buf, buf_len);
    free(buf);
    (void)total;
  }

  // Scene selection: Magick++'s Image exposes subImage()/subRange() which set
  // the underlying ImageInfo->scene and ImageInfo->number_scenes. Setting a
  // non-zero subRange drives ReadJP2Image into the opj_get_decoded_tile tile
  // branch rather than opj_decode. We force the J2K magick on the imageInfo
  // so the blob is decoded through the JP2 coder regardless of SetImageInfo.
  try {
    Magick::Image image;
    // Select the tile/scene: number_scenes = subRange, scene = subImage.
    // Keep at least 1 scene so number_scenes != 0; the scene index itself is
    // fuzzer-controlled and may exceed the real tile count.
    image.subImage(static_cast<size_t>(raw_scene) + 1u);
    image.subRange(1u);
    image.magick("J2K");
    // read(Blob) funnels into BlobToImage -> ReadImage -> ReadJP2Image, now
    // with number_scenes/scene set, hitting the per-tile allocation path.
    image.read(blob);
  } catch (Magick::Exception &) {
    return 0;
  } catch (std::exception &) {
    return 0;
  }

  return 0;
}

#include "travis.cc"