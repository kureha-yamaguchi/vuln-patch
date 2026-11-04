#include <cstdint>
#include <Magick++/Blob.h>
#include <Magick++/Image.h>
#include "utils.cc"

// H2: ReadJP2Image via the single-tile decode branch (opj_get_decoded_tile).
// Route-in through Magick::Image scene/subimage configuration + jp2 options,
// then Magick::Image::read(const Blob&) -- a public C++ entry point that no
// accepted harness drives, taking a different code branch inside ReadJP2Image
// than the opj_decode path the original PoC exercised.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Carve a few control fields from the front of the fuzz input; give the
  // fuzzer the whole range for the scene selection (controls which tile the
  // opj_get_decoded_tile branch asks OpenJPEG to allocate+read).
  if (size < 6)
    return 0;

  // scene index requested: full 16-bit range, NOT clamped.
  const unsigned int scene =
      static_cast<unsigned int>(data[0]) | (static_cast<unsigned int>(data[1]) << 8);
  // reduce factor option, drives cp_reduce (changes tile-component dims).
  const unsigned int reduce = static_cast<unsigned int>(data[2]) & 0x1f;
  // quality layers option.
  const unsigned int layers = static_cast<unsigned int>(data[3]) & 0xff;

  // The rest of the bytes are the codestream blob, passed unchanged so the
  // recorded PoC (a raw J2K codestream) remains a valid seed for this harness.
  const uint8_t *payload = data + 4;
  const size_t payload_size = size - 4;
  if (payload_size == 0)
    return 0;

  const Magick::Blob blob(payload, payload_size);

  Magick::Image image;
  try {
    // Force interpretation as a raw J2K codestream so IsJ2K() -> OPJ_CODEC_J2K
    // is taken inside ReadJP2Image (same dialect as the PoC).
    image.magick("J2K");

    // Configure single-tile scene decode: this is what makes ReadJP2Image take
    // the (image_info->number_scenes != 0 && image_info->scene != 0) branch
    // and call opj_get_decoded_tile instead of opj_decode.
    // Magick::Image::subImage / subRange set image_info->scene /
    // number_scenes on the underlying ImageInfo.
    image.subImage(scene);
    image.subRange(1);

    // Exercise the jp2:reduce-factor / jp2:quality-layers option paths that
    // perturb the trusted tile-component dimensions before allocation.
    {
      char buf[32];
      (void) snprintf(buf, sizeof(buf), "%u", reduce);
      image.defineValue("jp2", "reduce-factor", buf);
    }
    {
      char buf[32];
      (void) snprintf(buf, sizeof(buf), "%u", layers);
      image.defineValue("jp2", "quality-layers", buf);
    }

    // Public C++ entry point: Image::read(const Blob&) -> BlobToImage ->
    // ReadImage -> ReadJP2Image, now on the opj_get_decoded_tile branch.
    image.read(blob);
  } catch (Magick::Exception &) {
    return 0;
  } catch (std::exception &) {
    return 0;
  }
  return 0;
}

#include "travis.cc"