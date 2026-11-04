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

// Root cause: InterpretImageProperties() takes the attacker-controlled
// filename/property text and, when expanding an embedded expression that
// looks like a glob scene spec ("...[...]"), hands it to GlobExpression().
// GlobExpression walks the pattern with GetUTFOctets()/GetUTFCode() and
// calls into case-folding (__tolower_l) on bytes it decoded from UTF-8.
// A malformed multi-byte sequence / unbalanced bracket lets the pattern
// pointer advance past the terminating NUL, so a later tolower() dereferences
// out of bounds.
//
// The anchor PoC "%[#]%[*....]" is a label-coder filename whose embedded
// text contains a '[' ... ']' spec with a trailing invalid UTF-8 run.
//
// This harness keeps the reference bytes-to-API mapping (raw bytes become the
// filename string passed to Image::read("label:" + fileName)) so the recorded
// PoC remains a valid seed, then EXPLORES by:
//   - driving the same bytes through other coders that also funnel their
//     filename/property through InterpretImageProperties / GlobExpression
//     ("caption", "pango", "vid", plain read), and
//   - re-reading with case-insensitive-flavoured specs,
// so mutations reach GlobExpression along paths the label coder alone misses.

static bool validateFileName(const std::string &fileName)
{
  // Mirror the reference target's filter (avoid a known timeout pattern),
  // but keep it permissive so the PoC passes through unchanged.
  if (fileName.find("%#") != std::string::npos)
    return false;
  return true;
}

static void tryRead(const std::string &spec)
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

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
  // Same bounds guard as fuzzEncoderWithStringFilename: keep a little slack so
  // Magick++'s own bounds checks are exercised, and keep the PoC (12 bytes) in
  // range.
  if (size > MagickPathExtent)
    return 0;

  // ANCHOR: identical construction to the reference harness — raw bytes become
  // the filename string, no re-encoding, no length prefix.
  std::string fileName(reinterpret_cast<const char *>(data), size);

  if (!validateFileName(fileName))
    return 0;

  // Primary path: exactly what the recorded PoC exercised.
  tryRead("label:" + fileName);

  // EXPLORE: the same attacker-controlled text routed through other coders
  // whose readers also call InterpretImageProperties on the filename (and thus
  // GlobExpression via scene-spec detection). These open additional call paths
  // into the same unhardened region.
  tryRead("caption:" + fileName);
  tryRead("pango:" + fileName);

  // Bare read: SetImageInfo()/ReadImage() themselves parse the "name[scene]"
  // form, hitting GlobExpression through a different entry than the label
  // coder. Only do this for inputs that carry a bracket, i.e. the shape that
  // drives GlobExpression's scene-spec branch.
  if (fileName.find('[') != std::string::npos &&
      fileName.find(']') != std::string::npos)
    {
      tryRead(fileName);
      tryRead("txt:" + fileName);
    }

  return 0;
}

#include "travis.cc"