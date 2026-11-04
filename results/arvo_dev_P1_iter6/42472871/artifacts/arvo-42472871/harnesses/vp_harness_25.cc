#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>

#include <Magick++/Blob.h>
#include <Magick++/Image.h>

#include "utils.cc"
#include "encoder_utils.cc"

// H2: InterpretImageProperties reached via a pseudo-coder whose reader
// forwards image_info->filename (attacker-controlled fuzz text) directly
// into InterpretImageProperties -> GlobExpression -> __tolower_l.
//
// Route divergence from the reference harness:
//   - the reference target uses the "label" encoder and a validateFileName
//     filter that rejects "%#".
//   - this harness drives the SAME fuzz bytes through the "caption" encoder
//     (a different pseudo-coder reader that also interprets its filename as
//     embedded property text), with NO validate filter, so the fuzzer can
//     mutate into inputs the reference target cannot form.  It also exercises
//     Magick::Image::read(std::string) directly (not through
//     fuzzEncoderWithStringFilename), opening a second entry point into the
//     ReadImage -> InterpretImageProperties -> GlobExpression region.
//
// The bracket-class overrun in GlobExpression is triggered when the
// interpreted text is passed to SetImageInfo scene detection: a '[' present
// with a trailing ']' and multibyte/invalid UTF-8 octets inside the class.
// We give libFuzzer the whole payload range so it owns those controlling
// bytes; the PoC "%[#]%[*\xf7...\x5d" remains a valid seed because we splice
// the raw bytes unchanged after the "caption:" prefix.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Keep the reference harness's bytes-to-API mapping: raw string, no length
  // prefix, no re-encoding. Match its size guard so Magick++ bounds checks
  // stay in play.
  if (size > MagickPathExtent)
    return 0;

  std::string fileName(reinterpret_cast<const char *>(data), size);

  // New route: caption pseudo-coder interprets its filename as embedded text,
  // reaching InterpretImageProperties on attacker-controlled text without the
  // LABEL coder and without the reference harness's "%#" filter.
  try {
    Magick::Image image;
    image.read("caption:" + fileName);
  } catch (Magick::Exception &) {
  } catch (std::exception &) {
  }

  // Second entry point into the same region via a sibling pseudo-coder whose
  // reader also forwards the filename into InterpretImageProperties, giving a
  // different call order / branch state that mutations can explore after the
  // fix removes the caption crash.
  try {
    Magick::Image image2;
    image2.read("text:" + fileName);
  } catch (Magick::Exception &) {
  } catch (std::exception &) {
  }

  return 0;
}

#include "travis.cc"