#include <cstdint>

#include <Magick++/Blob.h>
#include <Magick++/Image.h>

#include "utils.cc"
#include "encoder_utils.cc"

// H5: GetLocaleInfoList sibling route into GlobExpression's bracket parser.
// Anchor: reproduce the recorded PoC exactly the way the reference harness
// does -- read "label:" + raw fuzz bytes as a filename, which routes through
// ReadLABELImage -> InterpretImageProperties -> GlobExpression.
// Explore: before the anchored read, drive the SAME fuzz bytes (NUL-terminated
// pattern) into MagickCore::GetLocaleInfoList, another unbounded GlobExpression
// caller, so the fixed build still exercises that route.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Match the reference harness's bounds check exactly.
  if (size > MagickPathExtent)
    return 0;

  // ---- EXPLORE: locale-list query path (H5) ----
  // Build a NUL-terminated pattern straight from the fuzz bytes and feed it to
  // GetLocaleInfoList, which calls GlobExpression(p->name, pattern, ...).
  {
    char *pattern = (char *) malloc(size + 1);
    if (pattern != NULL) {
      if (size > 0)
        memcpy(pattern, data, size);
      pattern[size] = '\0';

      try {
        MagickCore::ExceptionInfo *exception =
          MagickCore::AcquireExceptionInfo();
        size_t number_messages = 0;
        const MagickCore::LocaleInfo **messages =
          MagickCore::GetLocaleInfoList(pattern, &number_messages, exception);
        if (messages != (const MagickCore::LocaleInfo **) NULL)
          messages = (const MagickCore::LocaleInfo **)
            MagickCore::RelinquishMagickMemory((void *) messages);
        exception = MagickCore::DestroyExceptionInfo(exception);
      } catch (...) {
        free(pattern);
        return 0;
      }

      free(pattern);
    }
  }

  // ---- ANCHOR: reproduce the recorded PoC mapping exactly ----
  std::string fileName(reinterpret_cast<const char *>(data), size);

  Magick::Image image;
  try {
    image.read("label:" + fileName);
  } catch (Magick::Exception &e) {
  } catch (...) {
    return 0;
  }

  return 0;
}

#include "travis.cc"