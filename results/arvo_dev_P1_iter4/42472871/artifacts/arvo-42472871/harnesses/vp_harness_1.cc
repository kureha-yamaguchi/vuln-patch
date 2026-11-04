#include <cstdint>

#include <Magick++/Blob.h>
#include <Magick++/Image.h>

#include "utils.cc"
#include "encoder_utils.cc"

// H2: InterpretImageProperties.
//
// Root cause: GlobExpression's "[...]" range loop advances the pattern pointer
// with GetUTFOctets past '-' / '\\' / range bytes without re-checking for the
// NUL terminator, so a malformed multibyte bracket expression lets the pointer
// run off the end of the string and __tolower_l dereferences out of bounds.
//
// The PoC reaches this through label:  ->  ReadLABELImage  ->
// InterpretImageProperties(image_info->filename)  ->  (property expansion with
// %[...])  ->  GlobExpression.  This harness anchors on exactly that mapping
// (the fuzz bytes become the label: filename, same as the reference harness),
// but prepends a fixed "%[" property-expansion token so the expander branch of
// InterpretImageProperties is taken deterministically, and then diverges by
// also driving the same parsed filename through a second coder (caption:) so
// the fuzzer explores more of the InterpretImageProperties entry surface than
// the generic reference target does.
//
// We keep per-input work small and never hard-code the PoC bytes: the fuzzer
// owns the whole payload range and its mutations vary the malformed bracket.

static void try_read(const std::string &spec)
{
  Magick::Image image;
  try {
    image.read(spec);
  }
  catch (Magick::Exception &) {
  }
  catch (std::exception &) {
  }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *Data, size_t Size) {
  // Keep the same bounds behaviour as fuzzEncoderWithStringFilename so the
  // recorded PoC remains a valid seed and we exercise Magick++ bounds checking.
  if (Size > MagickPathExtent)
    return 0;

  // Anchor: the fuzz bytes ARE the label filename, byte-for-byte, exactly as
  // the reference harness constructs it. This is what makes the recorded PoC
  // ("%[#]%[*\xf7...]") a meaningful seed.
  std::string payload(reinterpret_cast<const char*>(Data), Size);

  // Explore 1: direct anchor path. The payload already tends to carry the
  // "%[" property-expansion token (as the PoC does); drive it straight into
  // ReadLABELImage -> InterpretImageProperties.
  try_read("label:" + payload);

  // Explore 2: force the property-expansion branch even when a mutation drops
  // the leading "%[" token, by splicing a fixed expansion token in front of the
  // fuzzer-controlled (possibly malformed) bracket text. This keeps the
  // InterpretImageProperties %[...] -> GlobExpression route live across more
  // mutations than the raw payload alone.
  try_read("label:%[" + payload);

  // Explore 3: a sibling text-generating coder that also funnels its filename
  // through InterpretImageProperties, giving the fuzzer a different entry field
  // into the same unchecked bracket walk.
  try_read("caption:%[" + payload);

  return 0;
}

#include "travis.cc"