#include <cstdint>
#include <Magick++/Blob.h>
#include <Magick++/Image.h>
#include "utils.cc"

// Harness H1: drive ReadJP2Image via the single-tile opj_get_decoded_tile branch.
//
// Route: Magick::Image::read(Blob) -> BlobToImage -> ReadImage -> ReadJP2Image,
// but with imageInfo->number_scenes and imageInfo->scene set non-zero so that
// ReadJP2Image takes the  opj_get_decoded_tile(..., scene-1)  branch instead of
// the opj_decode() branch exercised by the recorded PoC.
//
// subImage()/subRange() are Magick++ setters that populate ImageInfo->scene and
// ImageInfo->number_scenes -- a new route not taken by the existing JP2 harness.
//
// We also emit the fixed raw-J2K magic (ff 4f ff 51) so the fuzzer starts inside
// the J2K dialect (IsJ2K() -> OPJ_CODEC_J2K), while the SIZ geometry/component
// fields remain fully fuzzer-controlled (not clamped) so mismatched tile/component
// dimensions can be reached.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Need a few control bytes plus some payload.
  if (size < 4)
    return 0;

  // Carve a scene index from the fuzz bytes; give libFuzzer the whole range,
  // modulo a small bound so subImage picks a plausible tile index for the
  // single-tile decode path. The field that matters for the overread is the
  // SIZ geometry inside the J2K codestream, which stays fully controlled.
  unsigned int scene = (unsigned int)data[0];

  // Build the J2K container in the harness: force the raw-J2K magic so that
  // IsJ2K() succeeds and OPJ_CODEC_J2K is selected, then splice the remaining
  // fuzz bytes in as the rest of the codestream (SIZ marker + fields).
  //
  // Magic for raw J2K: FF 4F FF 51 (SOC + SIZ marker start).
  static const unsigned char j2k_magic[4] = { 0xff, 0x4f, 0xff, 0x51 };

  const uint8_t *payload = data + 1;
  size_t payload_len = size - 1;

  // Compose: if the remaining payload already starts with the J2K magic, keep
  // it verbatim (lets the recorded PoC flow through unchanged after the 1 control
  // byte). Otherwise prepend the magic so the fuzzer always lands in J2K.
  bool has_magic = (payload_len >= 4) &&
                   payload[0] == 0xff && payload[1] == 0x4f &&
                   payload[2] == 0xff && payload[3] == 0x51;

  unsigned char *buf = nullptr;
  size_t buf_len = 0;

  if (has_magic) {
    buf_len = payload_len;
    buf = (unsigned char *)malloc(buf_len ? buf_len : 1);
    if (buf == nullptr)
      return 0;
    memcpy(buf, payload, buf_len);
  } else {
    buf_len = 4 + payload_len;
    buf = (unsigned char *)malloc(buf_len ? buf_len : 1);
    if (buf == nullptr)
      return 0;
    memcpy(buf, j2k_magic, 4);
    if (payload_len)
      memcpy(buf + 4, payload, payload_len);
  }

  if (buf_len == 0) {
    free(buf);
    return 0;
  }

  try {
    const Magick::Blob blob(static_cast<const void *>(buf), buf_len);

    Magick::Image image;

    // Force the single-tile / scene-extract decode branch:
    //   image_info->number_scenes != 0  &&  image_info->scene != 0
    // subImage() sets ImageInfo->scene, subRange() sets ImageInfo->number_scenes.
    // These are the setters that steer ReadJP2Image into opj_get_decoded_tile().
    image.subImage(scene + 1);   // scene index 1..256 -> opj tile (scene-1)
    image.subRange(1);           // number_scenes = 1

    image.read(blob);

    // If decode somehow succeeded, poke the pixels so any under-sized component
    // buffer handed back is actually touched through the normal Magick++ API.
    (void)image.columns();
    (void)image.rows();
  } catch (Magick::Exception &) {
    free(buf);
    return 0;
  } catch (...) {
    free(buf);
    return 0;
  }

  free(buf);
  return 0;
}

#include "travis.cc"