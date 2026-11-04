#include <cstdint>

#include <Magick++/Blob.h>
#include <Magick++/Image.h>

#include "utils.cc"

// H3: drive the J2K codestream through the JPT (OPJ_CODEC_JPT) codec branch of
// ReadJP2Image.  ReadImage selects the codec from image_info->magick: when it
// equals "JPT", ReadJP2Image calls opj_create_decompress(OPJ_CODEC_JPT) instead
// of the J2K/JP2 path the recorded PoC exercises.  That codec feeds the SAME
// unchecked pixel-copy loop in ReadJP2Image (the root cause) through a distinct
// openjp2 tile-allocation path that the fix may not harden.
//
// The reference harness maps (data,size) to a Magick::Blob and calls
// image.read(blob); that is kept as the anchor so the recorded PoC remains a
// valid seed.  We diverge by forcing the magick/filename prefix to "JPT:" via
// magick(), so SetImageInfo/ReadImage route into the JPT codec branch.  The
// codestream markers (SIZ geometry, COD, tile parts) are owned entirely by the
// fuzzer.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size < 4)
    return 0;

  // Hand the raw codestream bytes straight to the blob, exactly as the
  // reference harness does (no length prefix, no re-encoding).  The fuzzer's
  // mutations of the PoC vary the SIZ/COD/tile fields that control the
  // mismatched tile/component geometry at the heart of the bug.
  const Magick::Blob blob(data, size);

  // Route 1: JPT codec branch.  Force the detected format to JPT so ReadImage
  // -> ReadJP2Image takes the OPJ_CODEC_JPT path.
  try {
    Magick::Image image;
    image.magick("JPT");          // selects LocaleCompare(magick,"JPT")==0 branch
    image.fileName("JPT:");       // reinforce the magick override on the ImageInfo
    image.read(blob);
  } catch (Magick::Exception &) {
    // Library-rejected input; nothing to report.
  } catch (...) {
    return 0;
  }

  // Route 2 (exploration on the fixed build, after the anchor would have
  // crashed on the vulnerable build): re-drive the same bytes through the
  // JPT-prefixed in-filename form, exercising the SetImageInfo magick-detection
  // path a second way.  Only reached when route 1 does not crash.
  try {
    Magick::Blob blob2(data, size);
    Magick::Image image2;
    image2.magick("JPT");
    image2.read(blob2);
    // Touch decoded geometry so the component copy loop results are consumed.
    (void) image2.columns();
    (void) image2.rows();
  } catch (Magick::Exception &) {
  } catch (...) {
    return 0;
  }

  return 0;
}

#include "travis.cc"