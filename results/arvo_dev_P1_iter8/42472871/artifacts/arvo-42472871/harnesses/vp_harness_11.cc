#include <cstdint>

#include <Magick++/Blob.h>
#include <Magick++/Image.h>

#include "utils.cc"
#include "encoder_utils.cc"

// Explore the H5 sibling route (GetLocaleInfoList) in addition to the
// anchored LABEL-coder path that drives the recorded PoC into GlobExpression.

using MagickCore::ExceptionInfo;
using MagickCore::LocaleInfo;

static bool validateFileName(const std::string &fileName)
{
  // Signature: this will most likely cause a timeout.
  if (fileName.find("%#") != -1)
    return false;

  return true;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *Data, size_t Size) {
  // 1) EXPLORE first: drive the same bytes through the H5 sibling route
  //    GetLocaleInfoList(pattern, &n, exception). This opens a NEW route
  //    (a project function no accepted harness calls) and exercises the
  //    same unbounded bracket parser in GlobExpression on the fixed build.
  if (Size <= MagickPathExtent) {
    char *pattern = (char *) malloc(Size + 1);
    if (pattern != NULL) {
      if (Size > 0)
        memcpy(pattern, Data, Size);
      pattern[Size] = '\0';

      try {
        ExceptionInfo *exception = MagickCore::AcquireExceptionInfo();
        size_t number_messages = 0;
        const LocaleInfo **messages =
          MagickCore::GetLocaleInfoList(pattern, &number_messages, exception);
        if (messages != (const LocaleInfo **) NULL)
          messages = (const LocaleInfo **)
            MagickCore::RelinquishMagickMemory((void *) messages);
        exception = MagickCore::DestroyExceptionInfo(exception);
      } catch (...) {
        free(pattern);
        return 0;
      }

      free(pattern);
    }
  }

  // 2) ANCHOR: reproduce the reference harness byte-to-API mapping exactly,
  //    so the recorded PoC still drives ReadLABELImage -> InterpretImageProperties
  //    -> GlobExpression on the vulnerable build.
  return fuzzEncoderWithStringFilename("label", Data, Size, validateFileName);
}

#include "travis.cc"