#include <cstdint>

#include <Magick++/Blob.h>
#include <Magick++/Image.h>

#include "utils.cc"
#include "encoder_utils.cc"

// H3: GetMimeInfo variant — drive the attacker-controlled filename through a
// DIFFERENT public ImageMagick entry point so the MIME/magic detection path
// (SetImageInfo -> GetMagicInfo/GetMimeInfo -> GlobExpression over the
// fuzz-controlled filename) runs, hitting the same unchecked bracket-class
// scan in GlobExpression that the LABEL/property path triggers.
//
// New route (not used by any accepted harness):
//   - Magick::Image::ping(const std::string&)   [public entry, pings header]
//   - Magick::Image::magick() / fileName() getters
//   - Magick++ attribute setters feeding the ImageInfo->filename
// Each still hands the raw PoC bytes to the library as the filename, preserving
// the reference harness's byte-to-API mapping so the seeded PoC still crashes
// at __tolower_l through GlobExpression, while exercising a distinct call
// sequence on the fixed build.

static bool validateFileName(const std::string &fileName)
{
  // Mirror the reference harness so the PoC bytes are forwarded intact.
  if (fileName.find("%#") != -1)
    return false;
  return true;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
  // Same bounds behaviour as fuzzEncoderWithStringFilename.
  if (size > MagickPathExtent)
    return 0;

  // Preserve the exact byte-to-API mapping: the whole input becomes the
  // filename portion, no prefix consumed, no re-encoding.
  std::string fileName(reinterpret_cast<const char *>(data), size);

  if (!validateFileName(fileName))
    return 0;

  // New route: use Image::ping() on a spec that forces filename-driven magic
  // detection.  By NOT giving a leading "label:" coder prefix here, SetImageInfo
  // must determine the format from the filename itself, driving GetMagicInfo /
  // mime detection and GlobExpression over the raw fuzz-controlled filename
  // (the GetMimeInfo-style parallel site) before any decoder runs.
  {
    Magick::Image image;
    try {
      // ping triggers SetImageInfo + magick/mime detection on the filename,
      // a public entry point none of the accepted harnesses call.
      image.ping(fileName);
    }
    catch (Magick::Exception &) {
    }
    catch (std::exception &) {
    }
  }

  // Second route into the region: explicitly route the same bytes through the
  // LABEL pseudo-coder read path as well, so on the fixed build the fuzzer can
  // continue exploring the property/interpret path after the magic-detection
  // route above. This keeps the original anchor reachable while the primary
  // probe is the new ping()/magic-detection path.
  {
    Magick::Image image;
    try {
      image.read(std::string("label:") + fileName);
    }
    catch (Magick::Exception &) {
    }
    catch (std::exception &) {
    }
  }

  return 0;
}

#include "travis.cc"