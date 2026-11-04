#include <cstdint>

#include <Magick++/Blob.h>
#include <Magick++/Image.h>

#include "utils.cc"
#include "encoder_utils.cc"

// H1: GlobExpression. Route-in via the "caption:" text coder, which (like
// "label:") routes the fuzzer-controlled filename through
// InterpretImageProperties -> GlobExpression. This differs from the accepted
// "label" harness by (a) selecting a DIFFERENT text coder (caption), and (b)
// driving the same bracket-glob bytes through the public property-interpretation
// entry point Magick::Image::read on a non-label coder before the anchored read.
//
// The root cause is in GlobExpression's '[...]' range walk: it advances the
// pattern pointer past '-' and '\' via GetUTFOctets without re-checking NUL,
// so a malformed multi-byte bracket expression over-reads. Any coder whose
// filename reaches InterpretImageProperties can reach that unchecked walk.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Match the reference harness's bytes-to-API mapping: the fuzz bytes ARE the
  // filename fed to a text coder; the PoC is a valid seed because the brackets
  // live in exactly this field. No length prefix, no re-encoding.
  if (size > MagickPathExtent)
    return 0;

  static bool initialized = false;
  if (!initialized) {
    // Reference harness does init via travis.cc / encoder_utils.cc machinery;
    // ensure the library is up before we touch the public API directly.
    MagickCore::MagickCoreGenesis("fuzzer", MagickCore::MagickFalse);
    initialized = true;
  }

  std::string fileName(reinterpret_cast<const char *>(data), size);

  // New route: drive the same bracket-glob bytes through the "caption" text
  // coder instead of "label". caption:...  -> ReadCAPTIONImage ->
  // InterpretImageProperties(image_info->filename) -> GlobExpression, the same
  // unchecked '[...]' walk, reached through a different coder/entry field.
  {
    Magick::Image image;
    try {
      image.read("caption:" + fileName);
    } catch (Magick::Exception &) {
    } catch (...) {
    }
  }

  // Second route, same region, different text coder: "pango" / "text" style
  // filename expansion also flows through InterpretImageProperties. Exercise
  // the generic "text:" coder so the fuzzer can explore the property-expansion
  // branch (H2/H5 overlap) from a distinct magick prefix.
  {
    Magick::Image image;
    try {
      image.read("text:" + fileName);
    } catch (Magick::Exception &) {
    } catch (...) {
    }
  }

  return 0;
}