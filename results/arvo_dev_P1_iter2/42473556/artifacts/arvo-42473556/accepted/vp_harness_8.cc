#include <cstdint>

#include <Magick++/Blob.h>
#include <Magick++/Image.h>

#include "utils.cc"

#include <cstddef>
#include <string>

// Route notes:
//  - The accepted harnesses drive the PoC through the C MagickWand API
//    (MagickReadImageBlob). This harness opens a DIFFERENT public route into
//    the same region: the Magick++ C++ entry point Magick::Image::read(const
//    Blob &) -> BlobToImage -> ReadImage -> ReadJP2Image, which the uncovered
//    list explicitly flags as not reached by any accepted harness.
//  - The bytes-to-API mapping for the main payload matches the reference
//    harness exactly: the trailing bytes of (data,size) become the Blob,
//    preserving the recorded PoC as a valid seed.
//  - Before the anchored read we exercise additional C++ entry points
//    (magick(), ping(), subImage/subRange via image_info, defineValue) so
//    that on the fixed build the fuzzer explores read() under several
//    ImageInfo configurations that the magick-wand route never sets.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Need at least the two 16-bit header words the reference harness consumed,
  // so the recorded PoC (shaped for that layout) still maps to the same Blob.
  const size_t header = sizeof(uint16_t) + sizeof(uint16_t);
  if (size < header)
    return 0;

  uint16_t a = *reinterpret_cast<const uint16_t *>(data);
  uint16_t b = *reinterpret_cast<const uint16_t *>(data + sizeof(uint16_t));

  const Magick::Blob blob(data + header, size - header);

  // Mode selector derived from the header bytes drives which configuration of
  // the C++ reader path the same payload flows through.
  unsigned mode = (unsigned)(a ^ b);

  try {
    Magick::Image image;

    // Force the JP2/J2K coder family via the magick() hint so the Blob is
    // routed into ReadJP2Image even when SetImageInfo would guess otherwise.
    switch (mode & 3u) {
      case 0: image.magick("JP2"); break;
      case 1: image.magick("J2K"); break;
      case 2: image.magick("JPT"); break;
      default: /* let SetImageInfo auto-detect */ break;
    }

    // Exercise option/scene paths of ReadImage/ReadJP2Image that the
    // magick-wand route does not set: reduce-factor and quality-layers map to
    // GetImageOption("jp2:...") inside ReadJP2Image, and the scene selector
    // reaches the opj_get_decoded_tile branch.
    if (mode & 4u)
      image.defineValue("jp2", "reduce-factor", std::to_string(a % 5u));
    if (mode & 8u)
      image.defineValue("jp2", "quality-layers", std::to_string(b % 4u));
    if (mode & 16u) {
      image.subImage((size_t)(a % 3u));
      image.subRange((size_t)(1u + (b % 2u)));
    }

    // ping() drives ReadImage with image->ping == MagickTrue, a path the
    // normal read()/magick-wand route does not take; the JP2 reader branches
    // on image->ping before opj_decode.
    if (mode & 32u) {
      image.ping(blob);
    } else {
      // Anchored route: the C++ Magick::Image::read(const Blob&) entry point,
      // reproducing the original crash stack through BlobToImage/ReadImage.
      image.read(blob);
    }

    // Touch a couple of accessors to keep post-read work on the fixed build.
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