#include <cstdint>

#include <Magick++/Blob.h>
#include <Magick++/Image.h>

#include "utils.cc"

// H1: ReadJP2Image via the scene / tile-decode branch.
//
// The accepted harnesses drive the JP2 blob through BlobToImage/read with no
// scene selection, so ReadJP2Image takes the opj_decode() path.  Here we select
// a subimage (image_info->scene / number_scenes) via Magick::Image::subImage /
// subRange BEFORE reading the blob, so ReadJP2Image takes the
// opj_get_decoded_tile() branch instead.  That branch produces a tile-sized
// per-component buffer with its own geometry, while the pixel copy loop still
// indexes comps[i].data[(y/dy)*(columns/dx)+x/dx] using full image geometry --
// the same root-cause mismatch, reached through a decode entry the opj_decode
// fix may not cover.
//
// New route evidence:
//   - uses Magick::Image::subImage()/subRange()/read()  (the Magick++ read(Blob)
//     frame plus scene-selection setters) -- none of which the accepted
//     harnesses (which go through BlobToImage / MagickReadImageBlob directly)
//     exercise.
//   - leaves the controlling SIZ subsampling / tile-size bytes entirely to the
//     fuzzer by passing the carved payload through unmodified, so mutations of
//     the PoC vary comps[i].w/h vs columns/rows freely.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Need at least the scene control byte plus a J2K magic header.
  if (size < 1 + 4) {
    return 0;
  }

  // Carve the scene index from the first byte.  Give libFuzzer the whole
  // range; do not clamp to a "safe" value -- the tile index flows straight
  // into opj_get_decoded_tile() (image_info->scene-1) and into the geometry
  // arithmetic.
  const unsigned int scene = static_cast<unsigned int>(data[0]) + 1u;

  const uint8_t *payload = data + 1;
  const size_t payload_size = size - 1;

  // Force the JP2/J2K dialect so SetImageInfo's content sniffing does not pull
  // the blob into another coder.  The reference PoC starts with the J2K SOC
  // marker (ff 4f) so a raw .j2k magick is the right container; if the fuzzer
  // mutates the magic away, forcing the format keeps us inside ReadJP2Image.
  const Magick::Blob blob(static_cast<const void *>(payload), payload_size);

  Magick::Image image;
  try {
    image.magick("J2K");
    // Select a subimage / tile.  These setters populate image_info->scene and
    // image_info->number_scenes, steering ReadJP2Image into the
    // opj_get_decoded_tile() branch rather than opj_decode().
    image.subImage(scene);
    image.subRange(1);
    image.read(blob);
  } catch (Magick::Exception &) {
    return 0;
  } catch (std::exception &) {
    return 0;
  }

  // Also try the explicit-JP2 container dialect on a fresh image so the fuzzer
  // can reach the JP2 (box-wrapped) path through the same scene branch.  This
  // covers the opj_create_decompress(OPJ_CODEC_JP2) vs _J2K selection inside
  // ReadJP2Image without re-finding the plain-decode crash.
  try {
    Magick::Image image2;
    image2.magick("JP2");
    image2.subImage(scene);
    image2.subRange(1);
    image2.read(blob);
  } catch (Magick::Exception &) {
    return 0;
  } catch (std::exception &) {
    return 0;
  }

  return 0;
}

#include "travis.cc"