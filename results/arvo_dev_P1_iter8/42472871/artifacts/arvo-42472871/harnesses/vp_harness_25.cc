#include <cstdint>

#include <Magick++/Blob.h>
#include <Magick++/Image.h>

#include "utils.cc"
#include "encoder_utils.cc"

// Reach the parallel GlobExpression caller GetLocaleInfoList (H5) through the
// MagickCore C API, while keeping the reference harness's exact byte-to-API
// mapping for the anchored crash path (label: + fileName via Image::read).

static bool validateFileName(const std::string &fileName)
{
  if (fileName.find("%#") != -1)
    return false;
  return true;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *Data, size_t Size) {
  // ---- Exploration: new route into GlobExpression via GetLocaleInfoList ----
  // Build a NUL-terminated pattern straight from the fuzz bytes and drive the
  // locale-list query path (H5) before the anchored crash path runs.
  if (Size <= MagickPathExtent)
  {
    char *pattern = (char *) malloc(Size + 1);
    if (pattern != (char *) NULL)
    {
      if (Size > 0)
        memcpy(pattern, Data, Size);
      pattern[Size] = '\0';

      MagickCore::ExceptionInfo *exception = MagickCore::AcquireExceptionInfo();
      size_t number_messages = 0;
      try {
        const MagickCore::LocaleInfo **messages =
          MagickCore::GetLocaleInfoList(pattern, &number_messages, exception);
        if (messages != (const MagickCore::LocaleInfo **) NULL)
          messages = (const MagickCore::LocaleInfo **)
            MagickCore::RelinquishMagickMemory((void *) messages);
      }
      catch (...) {
      }
      exception = MagickCore::DestroyExceptionInfo(exception);
      free(pattern);
    }
  }

  // ---- Anchor: exact reference-harness byte-to-API mapping ----
  return fuzzEncoderWithStringFilename("label", Data, Size, validateFileName);
}

#include "travis.cc"