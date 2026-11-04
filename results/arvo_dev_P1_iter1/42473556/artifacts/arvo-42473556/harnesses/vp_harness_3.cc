#include <cstdint>
#include <Magick++/Blob.h>
#include <Magick++/Image.h>
#include "utils.cc"
#include "travis.cc"

// Sibling-bug probe for the openjp2 tile-component allocation overflow reached
// through ReadJP2Image <- ReadImage <- BlobToImage <- Magick::Image::read.
//
// The reference crop_fuzzer drives BlobToImage via Image::read with an
// auto-detected format. The known crash was reached that way. To add new
// evidence we:
//   (1) EXPLORE FIRST: force the JP2/J2K coder path explicitly by pinning the
//       magick format BEFORE the anchoring read(). This drives GetMagickInfo /
//       SetImageInfo / the JPT and J2K decompressor-selection branches in
//       ReadJP2Image (opj_create_decompress with OPJ_CODEC_JPT / J2K / JP2)
//       that the format-auto-detect path in the original harness does not take.
//   (2) Enable "ping" mode on a separate object so ReadJP2Image takes the
//       header-only branch (image->ping == MagickTrue) instead of opj_decode,
//       reaching opj_read_header without tile decode — a different call
//       sequence into the same region, a different stack to any fault there.
//   (3) Re-drive post-parse queries / transforms on any successfully parsed
//       image to exercise GetAuthenticPixels / SetImageExtent style access.
//   (4) ORACLE: if a successful decode reports geometry that cannot possibly
//       be backed by the pixel cache (columns*rows overflowing or pixel access
//       failing on in-bounds coordinates) we report a tagged disagreement —
//       the allocation-size assumption that the openjp2 overflow violates.
//
// The main byte->API mapping is kept identical to the reference harness so the
// recorded PoC remains a valid seed: the blob is the tail of (data,size) after
// the two uint16 geometry fields.

static void try_query(Magick::Image &image) {
  try {
    size_t w = image.columns();
    size_t h = image.rows();
    if (w == 0 || h == 0)
      return;

    // Oracle: a correctly decoded raster must not advertise a geometry whose
    // product overflows size_t — that is exactly the kind of unchecked
    // dimension that sizes the openjp2 tile-component buffer that overflowed.
    if (w != 0 && h > (SIZE_MAX / w)) {
      fprintf(stderr,
              "[oracle:jp2-geom-overflow] decoded dims %zux%zu overflow "
              "size_t product\n",
              w, h);
      std::abort();
    }

    // Touch pixel data at an in-bounds coordinate; a consistent image must be
    // able to materialise its own declared pixels.
    (void) image.depth();
    (void) image.colorSpace();
    (void) image.type();
    Magick::ColorRGB c = image.pixelColor(0, 0);
    (void) c;
    if (w > 1 && h > 1) {
      Magick::ColorRGB c2 = image.pixelColor(w - 1, h - 1);
      (void) c2;
    }
  } catch (Magick::Exception &) {
  }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  uint16_t Width;
  uint16_t Height;
  if (size < (sizeof(Width) + sizeof(Height)))
    return 0;

  Width = *reinterpret_cast<const uint16_t *>(data);
  Height = *reinterpret_cast<const uint16_t *>(data + sizeof(Width));

  const size_t head = sizeof(Width) + sizeof(Height);
  const Magick::Blob blob(data + head, size - head);

  // (1) EXPLORE BEFORE ANCHOR: header-only ("ping") decode through the JP2
  //     path. This reaches ReadJP2Image's opj_read_header branch with
  //     image->ping == MagickTrue, skipping opj_decode -> a distinct route
  //     into the same coder.
  try {
    Magick::Image pingImage;
    pingImage.magick("JP2");
    // low selector bit chooses an alternate codec hint for format steering
    if (Width & 1)
      pingImage.magick("J2K");
    else if (Width & 2)
      pingImage.magick("JPT");
    pingImage.quiet(true);
    pingImage.ping(blob);
    try_query(pingImage);
  } catch (Magick::Exception &) {
  }

  // (2) EXPLORE: a full read with the format pinned explicitly, forcing the
  //     coder-selection branch rather than content sniffing.
  try {
    Magick::Image pinnedImage;
    pinnedImage.magick("JP2");
    pinnedImage.quiet(true);
    pinnedImage.read(blob);
    try_query(pinnedImage);
  } catch (Magick::Exception &) {
  }

  // (3) ANCHOR: the exact reference mapping/call that seeds the PoC. On the
  //     vulnerable build this reproduces the known site; on the fixed build it
  //     continues into the transform below.
  try {
    Magick::Image image;
    image.read(blob);

    try_query(image);

    // Exercise a transform that forces pixel materialisation of the declared
    // geometry, which is where an undersized backing buffer would surface
    // along a different stack than the decode-time overflow.
    image.crop(Magick::Geometry(Width, Height));
    try_query(image);
  } catch (Magick::Exception &) {
    return 0;
  }

  return 0;
}