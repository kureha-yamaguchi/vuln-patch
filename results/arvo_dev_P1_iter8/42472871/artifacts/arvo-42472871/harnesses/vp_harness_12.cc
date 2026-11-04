#include <cstdint>

#include <Magick++/Blob.h>
#include <Magick++/Image.h>

#include "utils.cc"
#include "encoder_utils.cc"

using namespace MagickCore;

static bool validateFileName(const std::string &fileName)
{
  // Signature: this will most likely cause a timeout.
  if (fileName.find("%#") != -1)
    return false;

  return true;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *Data, size_t Size) {

  // EXPLORE: drive the same fuzz bytes into the sibling GlobExpression caller
  // GetLocaleInfoList (H5). This runs BEFORE the anchored LABEL read so on the
  // fixed build (where the known crash is gone) the fuzzer still explores here.
  if (Size <= MagickPathExtent) {
    char *pattern = (char *) malloc(Size + 1);
    if (pattern != NULL) {
      if (Size > 0)
        memcpy(pattern, Data, Size);
      pattern[Size] = '\0';
      try {
        ExceptionInfo *exception = AcquireExceptionInfo();
        size_t number_messages = 0;
        const LocaleInfo **messages =
          GetLocaleInfoList(pattern, &number_messages, exception);
        if (messages != (const LocaleInfo **) NULL)
          messages =
            (const LocaleInfo **) RelinquishMagickMemory((void *) messages);
        exception = DestroyExceptionInfo(exception);
      } catch (...) {
        free(pattern);
        return 0;
      }
      free(pattern);
    }
  }

  // ANCHOR: reproduce the reference harness byte-to-API mapping exactly.
  return fuzzEncoderWithStringFilename("label", Data, Size, validateFileName);
}

#include "travis.cc"