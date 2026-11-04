#include <cstdint>

#include <Magick++/Blob.h>
#include <Magick++/Image.h>

#include "utils.cc"
#include "encoder_utils.cc"

// Explore H5: drive the fuzz bytes as a pattern into GetLocaleInfoList,
// a parallel GlobExpression caller, before anchoring the known LABEL path.
extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size > MagickPathExtent)
    return 0;

  // Build a NUL-terminated pattern from the raw fuzz bytes (fuzzer owns them).
  char *pattern = (char *) malloc(size + 1);
  if (pattern != NULL) {
    if (size > 0)
      memcpy(pattern, data, size);
    pattern[size] = '\0';

    // New route into the region: GetLocaleInfoList -> GlobExpression.
    try {
      MagickCore::ExceptionInfo *exception = MagickCore::AcquireExceptionInfo();
      size_t number_messages = 0;
      const MagickCore::LocaleInfo **messages =
        MagickCore::GetLocaleInfoList(pattern, &number_messages, exception);
      if (messages != (const MagickCore::LocaleInfo **) NULL)
        messages = (const MagickCore::LocaleInfo **)
          MagickCore::RelinquishMagickMemory((void *) messages);
      exception = MagickCore::DestroyExceptionInfo(exception);
    } catch (...) {
      // swallow: keep harness alive on the fixed build
    }

    free(pattern);
  }

  // Anchor: exact reference byte-to-API mapping for the recorded PoC.
  std::string fileName(reinterpret_cast<const char*>(data), size);

  Magick::Image image;
  try {
    image.read("label:" + fileName);
  }
  catch (Magick::Exception &e) {
  }
  catch (...) {
  }

  return 0;
}

#include "travis.cc"