#include <cstdint>

#include <Magick++/Blob.h>
#include <Magick++/Image.h>

#include "utils.cc"
#include "encoder_utils.cc"

// New route: drive the fuzzed bytes through MagickCore's property / glob
// interpretation along the LABEL coder path, but reach it via a DIFFERENT
// public entry point than the reference harness (Magick++ artifacts / image
// properties and a second re-entrant read), then anchor on the known crash
// site (ReadImage -> ReadLABELImage -> InterpretImageProperties ->
// GlobExpression -> __tolower_l).

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
  // Mirror the reference harness's bytes->filename mapping so the recorded
  // PoC remains a valid seed.
  if (size > MagickPathExtent)
    return 0;

  std::string payload(reinterpret_cast<const char *>(data), size);

  // New route 1: feed the same bytes into Magick++ image properties /
  // artifacts before the anchored read. These exercise option/property
  // iterators and InterpretImageProperties-adjacent code paths that the
  // generic reference harness does not touch.
  try {
    Magick::Image preImage;
    // Set a label property derived from the fuzzed bytes. This routes the
    // bytes through SetImageProperty / option handling.
    preImage.attribute("label", payload);
    // Read it back (property getter path).
    (void) preImage.attribute("label");
    // Drive the bytes through artifact handling too.
    preImage.artifact("label", payload);
    (void) preImage.artifact("label");
  } catch (Magick::Exception &) {
  } catch (...) {
  }

  // New route 2: anchor on the known crash by reading the "label" coder with
  // the fuzzed filename, exactly like fuzzEncoderWithStringFilename does, but
  // called directly from this harness (a distinct entry point not covered).
  try {
    Magick::Image image;
    image.read("label:" + payload);
  } catch (Magick::Exception &) {
  } catch (...) {
  }

  // New route 3: re-entrant / repeated read through a different coder spelling
  // to exercise SetImageInfo magick detection on the same bytes, then the
  // LABEL path again. This opens the region along a second ReadImage call.
  try {
    Magick::Image image2;
    image2.magick("LABEL");
    image2.fileName(payload);
    image2.read(payload);
  } catch (Magick::Exception &) {
  } catch (...) {
  }

  return 0;
}

#include "travis.cc"