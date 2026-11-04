#include <cstdint>

#include <Magick++/Blob.h>
#include <Magick++/Image.h>

#include "utils.cc"

// New route into the ReadJP2Image region: instead of driving the raw blob
// through Magick::Image::read(Blob) / BlobToImage like the accepted harnesses,
// we go through the MagickWand public entry point MagickReadImageBlob, which
// reaches BlobToImage -> ReadImage -> ReadJP2Image via a wand-owned ImageInfo.
// This exercises the same unvalidated-tile-dimension assumption through a
// distinct public API that no accepted harness calls.
#include <MagickWand/MagickWand.h>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Need at least the SOC+SIZ marker lead-in we are going to splice.
  if (size < 8)
    return 0;

  // Initialise the library and the wand environment exactly once.
  static const bool initialized = []() {
    MagickWandGenesis();
    return true;
  }();
  (void)initialized;

  // Build the J2K container in the harness: force the fuzzer to start inside
  // the raw-codestream dialect by prepending the fixed SOC (ff 4f) + SIZ
  // marker start (ff 51). The remaining bytes (SIZ length, Xsiz/Ysiz/XTsiz/
  // YTsiz, component Ssiz/XRsiz/YRsiz, COD/SOT/tile data) are owned entirely
  // by the fuzzer so it can drive the trusted tile dimensions into the
  // over-read region. IsJ2K() in the reader keys off the ff 4f ff 51 prefix,
  // selecting OPJ_CODEC_J2K.
  static const unsigned char kJ2KLeadIn[] = {0xff, 0x4f, 0xff, 0x51};

  size_t total = sizeof(kJ2KLeadIn) + size;
  unsigned char *buffer = (unsigned char *)malloc(total);
  if (buffer == (unsigned char *)NULL)
    return 0;
  memcpy(buffer, kJ2KLeadIn, sizeof(kJ2KLeadIn));
  memcpy(buffer + sizeof(kJ2KLeadIn), data, size);

  // Drive the spliced blob through the MagickWand public API. This is a new
  // route into ReadImage/BlobToImage/ReadJP2Image: a wand with its format hint
  // forced to J2K so SetImageInfo keeps the raw-codestream coder selection.
  MagickWand *wand = NewMagickWand();
  if (wand != (MagickWand *)NULL) {
    (void)MagickSetFormat(wand, "J2K");
    (void)MagickReadImageBlob(wand, buffer, total);
    DestroyMagickWand(wand);
  }

  free(buffer);
  return 0;
}

#include "travis.cc"