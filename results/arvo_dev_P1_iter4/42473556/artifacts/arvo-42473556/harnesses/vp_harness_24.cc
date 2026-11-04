#include <cstdint>
#include <Magick++/Blob.h>
#include <Magick++/Image.h>
#include "utils.cc"

// H2 route: drive the J2K codestream through the single-tile decode branch of
// ReadJP2Image (opj_get_decoded_tile) by configuring scene selection on the
// ImageInfo via the Magick++ API — subImage()/subRange() which set
// image_info->scene / number_scenes. This reaches ReadJP2Image along a path
// (scene>0) that the already-accepted BlobToImage/MagickReadImageBlob harnesses
// do not take, and uses Magick++ API entry points (Image::subImage,
// Image::subRange, Image::read) that no accepted harness calls.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Need at least a couple of bytes to carve the scene selector.
  if (size < 4)
    return 0;

  // Carve the scene index from the fuzz bytes. Hand libFuzzer the whole range
  // (do NOT clamp to a safe value): the controlling field for the
  // opj_get_decoded_tile branch is image_info->scene, which indexes into the
  // tile grid derived from the trusted SIZ dimensions. A scene inconsistent
  // with the actual tile count drives the same allocate-then-read assumption
  // through a different OpenJPEG entry point.
  uint16_t sceneSel = static_cast<uint16_t>(data[0]) |
                      (static_cast<uint16_t>(data[1]) << 8);
  uint16_t rangeLen = static_cast<uint16_t>(data[2]) |
                      (static_cast<uint16_t>(data[3]) << 8);

  // Remaining bytes are the raw codestream payload, passed byte-for-byte (no
  // re-encoding) exactly as the reference harness constructs its Blob, so the
  // recorded PoC remains a valid seed. The leading 4 bytes we consumed sit in
  // front; the PoC's own SOC/SIZ scaffold mutates freely in the payload.
  const uint8_t *payload = data + 4;
  size_t payload_len = size - 4;
  if (payload_len == 0)
    return 0;

  const Magick::Blob blob(payload, payload_len);

  Magick::Image image;
  try {
    // Configure single-tile / scene-selection decode mode on the ImageInfo
    // BEFORE reading. subImage() populates image_info->scene and
    // image_info->number_scenes, which makes ReadJP2Image take the
    // opj_get_decoded_tile(...) branch instead of opj_decode(...).
    // Both subImage and subRange are public Magick++ entry points not called
    // by any accepted harness.
    image.subImage(static_cast<size_t>(sceneSel));
    image.subRange(static_cast<size_t>(rangeLen) + 1);

    // Force the raw J2K codec selection so IsJ2K(sans,4) is likely true and the
    // decoder runs the OPJ_CODEC_J2K path (same dialect as the PoC).
    image.magick("J2K");

    // Drive the configured ImageInfo through the decode. On the vulnerable
    // build a scene/dimension-inconsistent codestream over-reads the
    // under-sized tile-component buffer inside opj_get_decoded_tile ->
    // opj_tcd_decode_tile, reached from ReadJP2Image's scene branch.
    image.read(blob);

    // Touch the result so any lazily-decoded pixels are realised along this
    // route as well.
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