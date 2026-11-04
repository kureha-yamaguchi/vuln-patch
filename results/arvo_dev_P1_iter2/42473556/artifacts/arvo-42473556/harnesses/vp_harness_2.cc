#include <cstdint>
#include <Magick++/Blob.h>
#include <Magick++/Image.h>
#include "utils.cc"

// New route into the region: instead of the generic read()+crop() the
// reference harness uses, this harness drives the SAME bytes through
// Magick::Image::read(const Blob&) with the image format forced to JP2 via
// magick(), so the JP2 coder (ReadJP2Image -> ReadImage -> BlobToImage)
// is exercised directly rather than through format auto-detection.  It then
// re-reads the same blob a second time into a fresh Image object, exercising
// repeated / re-entrant decode of the identical malformed JP2 codestream
// through the tile-allocation path named in the crash (opj_alloc_tile_component_data).
//
// Root cause under study: the JP2/OpenJPEG tile-component data buffer is sized
// from codestream header fields but read back with dimensions the header does
// not actually guarantee, so a crafted codestream drives a heap read past the
// allocation inside ReadJP2Image's pixel-import loop.  Any input that reaches
// the same tile-decode path with inconsistent header vs. tile geometry is a
// sibling.  Forcing the coder and re-entering it opens routes that the generic
// auto-detect harness does not take.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size == 0)
    return 0;

  // Anchor: same bytes-to-API mapping as the reference harness for the blob,
  // but WITHOUT the width/height prefix carving, so the PoC bytes map straight
  // into the JP2 codestream the coder parses.
  const Magick::Blob blob(data, size);

  // Route A: force the JP2 coder explicitly.  This selects the J2K/JP2 decode
  // path deterministically rather than relying on SetImageInfo magick sniffing.
  try {
    Magick::Image image;
    image.magick("JP2");
    image.read(blob);
  } catch (Magick::Exception &) {
  } catch (std::exception &) {
  }

  // Route B: re-entrant decode of the identical blob into a distinct object,
  // forcing the raw J2K codestream reader (the PoC begins ff 4f ff 51, a J2K
  // SOC/SIZ marker pair), driving the tile-component allocation path again.
  try {
    Magick::Image image2;
    image2.magick("J2K");
    image2.read(blob);
  } catch (Magick::Exception &) {
  } catch (std::exception &) {
  }

  // Route C: default auto-detected read on a fresh object, to let the fuzzer's
  // mutations also exercise the format-sniffing entry into the same region.
  try {
    Magick::Image image3;
    image3.read(blob);
  } catch (Magick::Exception &) {
  } catch (std::exception &) {
  }

  return 0;
}

#include "travis.cc"