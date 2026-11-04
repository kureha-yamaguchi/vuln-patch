#include <cstdint>

#include <Magick++/Blob.h>
#include <Magick++/Image.h>

#include "utils.cc"
#include "encoder_utils.cc"

// H2: InterpretImageProperties.
//
// Root cause: GlobExpression / InterpretImageProperties walk a '%[...]'
// pattern byte-by-byte with pattern += GetUTFOctets(pattern), trusting the
// multi-byte UTF-8 length byte without re-checking for the terminating NUL.
// A truncated / invalid UTF-8 sequence inside a '[...]' construct lets the
// pointer walk past the end of image_info->filename, and the out-of-range
// byte is handed to __tolower_l during case-insensitive comparison.
//
// The recorded PoC reached this through ReadLABELImage ("label:"). The LABEL
// coder is only ONE of many coders whose readers hand image_info->filename to
// InterpretImageProperties. This harness drives the SAME fuzz bytes through a
// DIFFERENT coder reader that interprets the filename as embedded text --
// CAPTION -- so a LABEL-path-only fix would not cover it. We also fan the same
// bytes through additional filename-text coders to open more routes into the
// same InterpretImageProperties / GlobExpression region.
//
// The bytes-to-API mapping matches the reference harness exactly: the fuzz
// bytes become the std::string filename passed to Magick::Image::read, no
// length prefix, no re-encoding. We do NOT clamp the controlling bytes (the
// '%[...]' pattern), so libFuzzer mutations freely vary the UTF-8 lead/
// continuation bytes that control the over-read.

static bool validateFileName(const std::string &fileName)
{
  // Mirror the reference harness guard: "%#" tends to cause timeouts, not
  // crashes, so deny it to keep the fuzzer focused on the real target.
  if (fileName.find("%#") != std::string::npos)
    return false;

  return true;
}

// Coders whose readers treat image_info->filename as text and feed it to
// InterpretImageProperties (same assumption as the LABEL path). We take the
// most direct divergent route first (caption) and then let the remaining
// coders broaden coverage into the identical region.
static const char *kTextCoders[] = {
  "caption",
  "label",
  "pango",
};

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *Data, size_t Size)
{
  // Same bounds check as fuzzEncoderWithStringFilename: keep the PoC a valid
  // seed (its 12 bytes fit comfortably).
  if (Size > MagickPathExtent)
    return 0;

  // Build the filename string exactly as the reference harness does: raw bytes,
  // no translation. This is what becomes image_info->filename and then the
  // embed_text / pattern that GlobExpression walks.
  std::string fileName(reinterpret_cast<const char *>(Data), Size);

  if (validateFileName(fileName) == false)
    return 0;

  // Carve a single selector byte to pick which filename-text coder to drive
  // on this execution, giving the fuzzer explicit control over the route into
  // InterpretImageProperties while leaving the whole pattern unclamped. We
  // derive it from the input itself (last byte) so the PoC still exercises a
  // deterministic coder and mutations can flip the route.
  size_t selector = 0;
  if (Size > 0)
    selector = (size_t) Data[Size - 1];
  const char *encoder =
    kTextCoders[selector % (sizeof(kTextCoders) / sizeof(kTextCoders[0]))];

  // Primary: the divergent route -- interpret the fuzzed pattern as the
  // filename text for a non-LABEL coder, reaching InterpretImageProperties /
  // GlobExpression / __tolower_l along a path the LABEL-specific fix misses.
  {
    Magick::Image image;
    try {
      image.read(std::string(encoder) + ":" + fileName);
    }
    catch (Magick::Exception &) {
    }
    catch (std::exception &) {
    }
  }

  return 0;
}

#include "travis.cc"