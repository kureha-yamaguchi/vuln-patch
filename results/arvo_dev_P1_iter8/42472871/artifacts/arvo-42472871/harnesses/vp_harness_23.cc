#include <cstdint>

#include <Magick++/Blob.h>
#include <Magick++/Image.h>

#include "utils.cc"
#include "encoder_utils.cc"

// Explore H5: drive the fuzz bytes (as a NUL-terminated glob pattern) through
// GetLocaleInfoList, a sibling caller of GlobExpression, BEFORE the anchored
// LABEL-coder read that reproduces the known crash. On the fixed build the
// GetLocaleInfoList route runs for every input; on the vulnerable build the
// anchored read still reproduces the known site.

static bool validateFileName(const std::string &fileName)
{
  // Signature: this will most likely cause a timeout.
  if (fileName.find("%#") != std::string::npos)
    return false;

  return true;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // ---- EXPLORATION: feed the same bytes into GetLocaleInfoList ----
  // This drives the fuzz pattern through a different GlobExpression caller.
  if (size <= MagickPathExtent)
  {
    char *pattern = (char *) malloc(size + 1);
    if (pattern != (char *) NULL)
    {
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
      }
      catch (...) {
        free(pattern);
        return 0;
      }

      free(pattern);
    }
  }

  // ---- ANCHOR: reproduce the reference harness byte-to-API mapping ----
  return fuzzEncoderWithStringFilename("label", data, size, validateFileName);
}

#include "travis.cc"