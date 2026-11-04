#include <cstdint>

#include <Magick++/Blob.h>
#include <Magick++/Image.h>
#include <Magick++/STL.h>
#include <Magick++/Functions.h>

#include "utils.cc"
#include "encoder_utils.cc"

#include <string>
#include <list>

// New route: drive the fuzzed bytes through Magick::readImages(), which enters
// MagickCore ReadImages() (an uncovered route-in that is NOT ReadImage directly).
// ReadImages performs filename glob/option expansion before dispatching to the
// label coder, exercising InterpretImageProperties -> GlobExpression along a path
// distinct from Image::read(). We also exercise the ImageInfo option-iterator
// public API (ResetImageOptionIterator/GetNextImageOption) via the Magick++
// options layer by querying image properties afterwards.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Match the reference harness's bytes->string mapping exactly so the recorded
  // PoC remains a valid seed.
  if (size > MagickPathExtent)
    return 0;

  std::string payload(reinterpret_cast<const char *>(data), size);

  // Mirror the reference validate(): skip the known-timeout "%#" case.
  if (payload.find("%#") != std::string::npos)
    return 0;

  const std::string spec = std::string("label:") + payload;

  // Route 1 (new public entry point): Magick::readImages -> MagickCore ReadImages.
  // This enters the region through ReadImages()'s own filename/glob handling
  // rather than Image::read()'s single-image path.
  {
    std::list<Magick::Image> imageList;
    try {
      Magick::readImages(&imageList, spec);
    }
    catch (Magick::Exception &) {
    }
    catch (std::exception &) {
    }

    // Drive the resulting images through the property-iteration public API,
    // which re-enters InterpretImageProperties-adjacent property machinery.
    try {
      for (std::list<Magick::Image>::iterator it = imageList.begin();
           it != imageList.end(); ++it) {
        (void) it->columns();
        (void) it->rows();
        // Re-interpret a label artifact expansion on the decoded image; this
        // can push a fuzzed property string back through the interpreter.
        try {
          (void) it->attribute("label");
        }
        catch (...) {
        }
      }
    }
    catch (...) {
    }
  }

  // Route 2 (sibling single-image entry, but through ping): a different public
  // decode mode than Image::read(), still reaching the coder dispatch and the
  // property-interpretation path for formats that interpret their filename.
  {
    Magick::Image image;
    try {
      image.ping(spec);
    }
    catch (Magick::Exception &) {
    }
    catch (std::exception &) {
    }
  }

  return 0;
}

#include "travis.cc"