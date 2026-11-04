#include <cstdint>

#include <Magick++/Blob.h>
#include <Magick++/Image.h>

#include "utils.cc"
#include "encoder_utils.cc"

// The PoC anchor: feed the fuzz bytes to the LABEL coder exactly the way the
// reference harness does, so the recorded PoC still reaches GlobExpression via
// InterpretImageProperties.  Around that anchor we open a NEW route into the
// same faulting helper (GlobExpression) through a listing entry point,
// GetLocaleInfoList (H5), which has not been exercised by any accepted harness.

static bool validateFileName(const std::string &fileName)
{
  // Signature: this will most likely cause a timeout.
  if (fileName.find("%#") != std::string::npos)
    return false;

  return true;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // ---- EXPLORE: drive the same bytes through the locale-list query path ----
  // This runs before the anchored call so that on the FIXED build (where the
  // LABEL crash is gone) the fuzzer continues to explore GetLocaleInfoList.
  if (size <= MagickPathExtent) {
    // NUL-terminated pattern carved from the whole fuzz range.
    char *pattern = (char *) malloc(size + 1);
    if (pattern != NULL) {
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

  // ---- ANCHOR: reproduce the PoC path exactly as the reference harness ----
  return fuzzEncoderWithStringFilename("label", data, size, validateFileName);
}

#include "travis.cc"