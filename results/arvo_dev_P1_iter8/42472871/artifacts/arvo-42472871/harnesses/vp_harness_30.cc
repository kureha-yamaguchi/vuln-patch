#include <cstdint>

#include <Magick++/Blob.h>
#include <Magick++/Image.h>

#include "utils.cc"
#include "encoder_utils.cc"

// Explore H5: drive the SAME fuzz bytes through GetLocaleInfoList(), a
// sibling GlobExpression caller, BEFORE replaying the anchored LABEL-coder
// path that reproduces the known crash. On the fixed build (where the LABEL
// path no longer crashes) the fuzzer then explores the locale-list route.

static bool validateFileName(const std::string &fileName)
{
  // Signature: this will most likely cause a timeout.
  if (fileName.find("%#") != std::string::npos)
    return false;

  return true;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *Data, size_t Size) {
  // NEW ROUTE (H5): feed the fuzz bytes as a glob pattern straight into
  // GetLocaleInfoList, which calls GlobExpression(p->name, pattern, ...).
  // This exercises a public listing entry point no accepted harness calls.
  if (Size <= MagickPathExtent) {
    char *pattern = (char *) malloc(Size + 1);
    if (pattern != NULL) {
      if (Size != 0)
        memcpy(pattern, Data, Size);
      pattern[Size] = '\0';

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

  // ANCHOR: replay the recorded PoC exactly as the reference harness does,
  // so the seeded PoC still reaches the LABEL/InterpretImageProperties/
  // GlobExpression path on the vulnerable build.
  return fuzzEncoderWithStringFilename("label", Data, Size, validateFileName);
}

#include "travis.cc"