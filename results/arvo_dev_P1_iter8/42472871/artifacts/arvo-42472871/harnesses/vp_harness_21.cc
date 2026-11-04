#include <cstdint>

#include <Magick++/Blob.h>
#include <Magick++/Image.h>

#include "utils.cc"
#include "encoder_utils.cc"

#include <string>

// Pull in the MagickCore C API we want to exercise as a sibling route.
#include <MagickCore/MagickCore.h>

using namespace MagickCore;

static bool validateFileName(const std::string &fileName)
{
  // Signature: this will most likely cause a timeout.
  if (fileName.find("%#") != std::string::npos)
    return false;

  return true;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {

  // --- NEW ROUTE (H5): drive the same bytes through GetLocaleInfoList, a
  // sibling GlobExpression caller, BEFORE the anchored crash so that on the
  // fixed build the fuzzer explores this list-query path too. ---
  if (size <= (size_t) MagickPathExtent) {
    char *pattern = (char *) malloc(size + 1);
    if (pattern != (char *) NULL) {
      if (size != 0)
        memcpy(pattern, data, size);
      pattern[size] = '\0';

      MagickCore::ExceptionInfo *exception = AcquireExceptionInfo();
      if (exception != (MagickCore::ExceptionInfo *) NULL) {
        size_t number_messages = 0;
        const MagickCore::LocaleInfo **messages =
          GetLocaleInfoList(pattern, &number_messages, exception);
        if (messages != (const MagickCore::LocaleInfo **) NULL)
          messages = (const MagickCore::LocaleInfo **)
            RelinquishMagickMemory((void *) messages);
        exception = DestroyExceptionInfo(exception);
      }
      free(pattern);
    }
  }

  // --- ANCHOR: reproduce the recorded PoC exactly as the reference harness
  // does, so the known crash site (ReadLABELImage -> InterpretImageProperties
  // -> GlobExpression -> __tolower_l) is still reached by the seed. ---
  return fuzzEncoderWithStringFilename("label", data, size, validateFileName);
}

#include "travis.cc"