#include <cstdint>

#include <Magick++/Blob.h>
#include <Magick++/Image.h>

#include "utils.cc"
#include "encoder_utils.cc"

using namespace MagickCore;

static bool validateFileName(const std::string &fileName)
{
  if (fileName.find("%#") != -1)
    return false;
  return true;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {

  // EXPLORE (H5): drive the same fuzz bytes directly into GetLocaleInfoList,
  // a parallel GlobExpression caller, via a NUL-terminated pattern before the
  // anchored LABEL-coder path runs.
  if (size <= MagickPathExtent) {
    char *pattern = (char *) malloc(size + 1);
    if (pattern != NULL) {
      memcpy(pattern, data, size);
      pattern[size] = '\0';
      try {
        ExceptionInfo *exception = AcquireExceptionInfo();
        size_t number_messages = 0;
        const LocaleInfo **messages =
          GetLocaleInfoList(pattern, &number_messages, exception);
        if (messages != (const LocaleInfo **) NULL)
          messages = (const LocaleInfo **) RelinquishMagickMemory((void *) messages);
        exception = DestroyExceptionInfo(exception);
      } catch (...) {
        free(pattern);
        return 0;
      }
      free(pattern);
    }
  }

  // ANCHOR: reproduce the reference harness's exact byte-to-API mapping so the
  // recorded PoC still reaches the LABEL coder / InterpretImageProperties /
  // GlobExpression path.
  return fuzzEncoderWithStringFilename("label", data, size, validateFileName);
}

#include "travis.cc"