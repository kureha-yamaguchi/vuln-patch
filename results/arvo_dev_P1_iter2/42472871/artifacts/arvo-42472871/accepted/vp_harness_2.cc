#include <cstdint>

#include <Magick++/Blob.h>
#include <Magick++/Image.h>

#include "utils.cc"
#include "encoder_utils.cc"

// Anchor: feed the raw PoC bytes as the filename exactly like the reference
// harness, but diverge by (a) dropping the restrictive validateFileName check
// so more of the same glob/property-interpretation space is reachable, and
// (b) driving the same parsed filename through sibling coders that also route
// into InterpretImageProperties -> GlobExpression (the crash region).

static void driveEncoder(const std::string &encoder, const std::string &fileName)
{
  Magick::Image image;
  try {
    image.read(encoder + ":" + fileName);
  }
  catch (Magick::Exception &) {
  }
  catch (std::exception &) {
  }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
  // Same bounds-check the reference harness / encoder_utils applies: keep the
  // PoC within the path-extent window so the byte->filename mapping matches.
  if (size > MagickPathExtent)
    return 0;

  // Exact byte-to-API mapping of the reference harness: the entire input
  // becomes the filename string, no prefix consumed, no re-encoding.
  std::string fileName(reinterpret_cast<const char *>(data), size);

  // Most direct route first: the LABEL coder, which calls
  // InterpretImageProperties(image_info->filename) -> GlobExpression, the
  // exact crash path. We intentionally do NOT run validateFileName here so
  // sibling inputs (e.g. ones containing "%#") also reach the region.
  driveEncoder("label", fileName);

  // Explore: other coders whose readers also interpret the filename as an
  // embedded property/annotation string, reaching InterpretImageProperties
  // and thus GlobExpression along different call paths.
  driveEncoder("caption", fileName);
  driveEncoder("text", fileName);

  return 0;
}

#include "travis.cc"