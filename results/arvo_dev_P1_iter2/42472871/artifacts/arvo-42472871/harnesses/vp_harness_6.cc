#include <cstdint>
#include <Magick++/Blob.h>
#include <Magick++/Image.h>

#include "utils.cc"
#include "encoder_utils.cc"

// New route into InterpretImageProperties / GlobExpression:
//
// The accepted harnesses reach the glob/property-interpretation region through
// the "label" coder (ReadLABELImage -> InterpretImageProperties -> GlobExpression)
// and through the Get*List() glob APIs directly.
//
// Here we take DIFFERENT public entry points into the SAME region:
//   (a) the "caption" coder, whose ReadCAPTIONImage also feeds the
//       filename through InterpretImageProperties -> GlobExpression, but via a
//       separate coder entry path that no accepted harness exercises; and
//   (b) we first seed Magick++ Image options/artifacts and attributes so that
//       the "%[name]" property lookups inside InterpretImageProperties walk the
//       option/artifact iterators (GetNextImageOption / GetNextImageArtifact),
//       which invoke GlobExpression on attacker-influenced key strings -- a
//       distinct path into __tolower_l that the label-only route does not take.
//
// The fuzzed bytes keep the reference harness's bytes->filename mapping so the
// recorded PoC remains a valid seed: the same "%[...]" glob expression is passed
// as the image filename to the coder.

static bool validateFileName(const std::string &fileName)
{
  // Same guard the reference harness used: the "%#" prefix is a known timeout
  // trigger, not the crash under analysis.
  if (fileName.find("%#") != std::string::npos)
    return false;
  return true;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
  // Allow a bit extra to make sure we do proper bounds checking in Magick++.
  if (size > MagickPathExtent)
    return 0;

  std::string payload(reinterpret_cast<const char *>(data), size);

  if (!validateFileName(payload))
    return 0;

  // ---- New route (a): seed option/artifact/attribute state, then drive the
  // same glob/property-interpretation region through the "caption" coder. ----
  try {
    Magick::Image image;

    // Seed Magick++ image options and artifacts whose *keys* are taken from the
    // fuzzed payload. When InterpretImageProperties expands "%[...]" it iterates
    // these and runs GlobExpression over the key strings, reaching the same
    // __tolower_l site via a different data source than the label coder.
    if (!payload.empty()) {
      try { image.defineValue("fuzz", payload, payload); } catch (...) {}
      try { image.artifact(payload, payload); } catch (...) {}
      try { image.attribute(payload, payload); } catch (...) {}
      try { image.defineSet(payload, true); } catch (...) {}
    }

    // Drive the payload (which carries the "%[...]" glob expression from the
    // PoC) through the caption coder. ReadCAPTIONImage, like ReadLABELImage,
    // calls InterpretImageProperties on the filename -> GlobExpression.
    image.read("caption:" + payload);
  }
  catch (Magick::Exception &) {
  }
  catch (std::exception &) {
  }

  // ---- Anchor: reproduce the original route through the "label" coder, with
  // the recorded bytes->filename mapping preserved, so the PoC seed still fires
  // the known crash on the vulnerable build -- but only after the new route
  // above has run (so on a fixed build the new route is explored too). ----
  try {
    Magick::Image image;
    image.read("label:" + payload);
  }
  catch (Magick::Exception &) {
  }
  catch (std::exception &) {
  }

  return 0;
}

#include "travis.cc"