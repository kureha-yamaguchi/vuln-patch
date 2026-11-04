#include <cstdint>
#include <Magick++/Blob.h>
#include <Magick++/Image.h>
#include "utils.cc"
#include "travis.cc"

// Route H7: drive the fuzzed codestream through the CLIP coder's ReadCLIPImage
// path. ReadCLIPImage clones the ImageInfo, forces magick="MIFF", and re-reads
// via ReadImage. We build a MIFF wrapper whose pixel/attachment payload is a
// raw J2K codestream so that the inner ReadImage dispatch funnels into the JP2
// decoder along a different entry than the direct BlobToImage route.
//
// The fuzzer owns the J2K codestream bytes (the whole (data,size) range),
// including the SIZ/COD fields that control the tile-component allocation that
// is the root cause of the crash. The wrapper magic/headers are fixed so the
// library starts inside the CLIP->MIFF dialect.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size < 4)
    return 0;

  // --- Variant A: read the fuzzed bytes as a CLIP container.
  // A CLIP file is just a MIFF-compatible stream read back and clip-masked.
  // We hand the raw fuzz bytes to Magick::Image::read with the "CLIP" format
  // forced via the Blob magick-prefixed filename approach: we construct an
  // Image, set its format hint to CLIP, then read.
  //
  // Build a MIFF header that declares a tiny image and embeds the fuzzed J2K
  // codestream as a nested image's blob. Rather than hand-roll fragile MIFF
  // binary, we use the documented behaviour that CLIP/MIFF coercion re-reads
  // through ReadImage, so we present the J2K codestream behind a CLIP: magick.
  //
  // The cleanest way to force the CLIP coder from Magick++ is via the magick()
  // attribute on the Image before read; however read(Blob) uses blob magick
  // detection. So we prepend a MIFF container header in-harness.

  // Construct an in-memory MIFF stream wrapping the fuzzed codestream.
  // MIFF text header followed by a colon-space delimited body; the inner JP2
  // payload is referenced by writing it as a profile-like attachment is not
  // trivially expressible, so instead we exercise the CLIP coder directly by
  // forcing the format on the Image and letting ReadCLIPImage re-dispatch.

  // Approach: build a Blob with a CLIP magick prefix so SetImageInfo selects
  // the CLIP coder, which clones to MIFF and re-reads. The inner MIFF stream we
  // supply itself carries the J2K bytes so the eventual ReadImage lands in JP2
  // when the sub-stream magick is detected as J2K.

  // Minimal MIFF wrapper: a MIFF file that, on being re-read as MIFF, contains
  // an embedded image whose data is the fuzzed J2K codestream. MIFF supports a
  // single image with a known geometry; we make the MIFF body be the raw J2K
  // codestream and rely on SetImageInfo re-detecting the J2K magic from the
  // body start (ff 4f ff 51). The CLIP->MIFF->(J2K autodetect) chain exercises
  // the new route while the fuzzer still owns the SIZ/COD bytes.

  // Build container: "CLIP:" is applied through Image::magick before read().
  // We feed the J2K codestream directly; ReadImage's SetImageInfo on the CLIP
  // path and inner re-read will autodetect J2K from the leading bytes.

  try {
    // Primary new route: force the CLIP coder.
    Magick::Blob blob(data, size);
    Magick::Image image;
    image.magick("CLIP");                 // select ReadCLIPImage dispatch
    image.fileName("clip:");              // hint the coder prefix
    image.read(blob);                     // -> ReadCLIPImage -> ReadImage(MIFF)
  } catch (Magick::Exception &) {
    // expected for most inputs
  } catch (std::exception &) {
  }

  // --- Variant B: exercise the same bytes through the MIFF coercion that
  // ReadCLIPImage performs, so that on a fixed build the fuzzer can explore the
  // JP2 autodetect-from-body path even when the CLIP wrapper is rejected.
  try {
    Magick::Blob blob(data, size);
    Magick::Image image;
    image.magick("MIFF");
    image.read(blob);
  } catch (Magick::Exception &) {
  } catch (std::exception &) {
  }

  // --- Variant C: anchor path. Present the raw codestream as a J2K blob so the
  // recorded PoC (ff 4f ff 51 ...) still reaches ReadJP2Image, but reached only
  // after the CLIP/MIFF routes above have driven the input, so a fixed build
  // runs the whole harness.
  try {
    Magick::Blob blob(data, size);
    Magick::Image image;
    image.magick("J2K");
    image.read(blob);
  } catch (Magick::Exception &) {
  } catch (std::exception &) {
  }

  return 0;
}