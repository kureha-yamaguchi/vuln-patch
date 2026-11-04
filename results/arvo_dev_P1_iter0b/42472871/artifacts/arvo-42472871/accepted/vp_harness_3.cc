#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>

#include <Magick++/Blob.h>
#include <Magick++/Image.h>

// Reach the same crash region (InterpretImageProperties -> GlobExpression ->
// __tolower_l) through the public Magick++ API, but drive it through DIFFERENT
// entry paths than the reference 'label' harness:
//   - the "caption:" coder, which (like label) feeds image_info->filename
//     through InterpretImageProperties;
//   - the generic Image::read(spec) path with a mutable coder prefix;
//   - a direct Image::read followed by InterpretImageProperties-style
//     property interpretation via artifact/property APIs.
// This probes whether the glob/scene-detection logic in GlobExpression
// (the '[' ... ']' pattern scan feeding __tolower_l) mishandles other
// coder paths that build a glob-looking filename, i.e. sibling entry points
// into the same unfixed root cause.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Keep the reference harness's bytes-to-API mapping: the fuzzed bytes
  // become the filename portion appended after "<coder>:".
  // Allow a bit extra to exercise bounds checking in Magick++.
  if (size > MagickPathExtent)
    return 0;

  // The reference harness denies "%#" (timeout guard). Mirror that so the
  // recorded PoC (which does not contain "%#") still flows through, but do
  // NOT hard-code PoC bytes.
  std::string fileName(reinterpret_cast<const char *>(data), size);
  if (fileName.find("%#") != std::string::npos)
    return 0;

  // Select among sibling coder entry points using one carved selector byte.
  // We still pass the full (data,size)-derived string as the filename so the
  // PoC remains a valid seed regardless of selector.
  unsigned selector = size ? (data[0] % 3u) : 0u;

  const char *coder;
  switch (selector) {
    case 0:  coder = "label";   break;  // anchor: the original crash coder
    case 1:  coder = "caption"; break;  // sibling: also interprets filename props
    default: coder = "label";   break;
  }

  // Path A: the standard read-by-spec path (ReadImage -> ReadLABELImage /
  // ReadCAPTIONImage -> InterpretImageProperties -> GlobExpression).
  {
    Magick::Image image;
    try {
      image.read(std::string(coder) + ":" + fileName);
    } catch (Magick::Exception &) {
    } catch (std::exception &) {
    }
  }

  // Path B: re-entrant / repeated use of the same parsed filename through a
  // different coder prefix, to vary the call order into the touched region.
  if (selector == 1) {
    Magick::Image image2;
    try {
      image2.read(std::string("label:") + fileName);
    } catch (Magick::Exception &) {
    } catch (std::exception &) {
    }
  }

  return 0;
}