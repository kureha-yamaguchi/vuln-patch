#include <cstdint>

#include <Magick++/Blob.h>
#include <Magick++/Image.h>

#include "utils.cc"
#include "encoder_utils.cc"

// Pull in the MagickCore C API for the sibling route (H5: GetLocaleInfoList).
#include <MagickCore/MagickCore.h>

using namespace MagickCore;

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Keep the reference harness's byte-to-API mapping EXACTLY for the anchor:
  // the whole (data, size) becomes the filename after "label:".
  if (size > MagickPathExtent)
    return 0;

  std::string fileName(reinterpret_cast<const char *>(data), size);

  // ---- NEW ROUTE (H5): drive the same fuzz bytes into GetLocaleInfoList,
  // whose pattern argument is handed straight to GlobExpression's unbounded
  // bracket parser.  Run this BEFORE the anchor so that on the fixed build
  // (where the anchor no longer crashes) the fuzzer still explores this path.
  {
    // NUL-terminated pattern carved from the fuzz bytes; fuzzer owns the bytes.
    char *pattern = (char *) malloc(size + 1);
    if (pattern != (char *) NULL) {
      if (size != 0)
        memcpy(pattern, data, size);
      pattern[size] = '\0';

      ExceptionInfo *exception = AcquireExceptionInfo();
      if (exception != (ExceptionInfo *) NULL) {
        size_t number_messages = 0;
        const LocaleInfo **messages =
          GetLocaleInfoList(pattern, &number_messages, exception);
        if (messages != (const LocaleInfo **) NULL)
          messages = (const LocaleInfo **)
            RelinquishMagickMemory((void *) messages);
        exception = DestroyExceptionInfo(exception);
      }
      free(pattern);
    }
  }

  // ---- ANCHOR: reproduce the PoC path through Magick::Image::read, exactly
  // as the reference harness feeds the bytes (no validate callback, no extra
  // early-return check).
  Magick::Image image;
  try {
    image.read("label:" + fileName);
  }
  catch (Magick::Exception &e) {
  }
  catch (...) {
    return 0;
  }

  return 0;
}

#include "travis.cc"