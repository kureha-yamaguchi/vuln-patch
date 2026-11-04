#include <cstdint>

#include <Magick++/Blob.h>
#include <Magick++/Image.h>

#include "utils.cc"
#include "encoder_utils.cc"

// Bring the MagickCore C API into scope for the exploration route (H5).
#include <MagickCore/MagickCore.h>

static bool validateFileName(const std::string &fileName)
{
  // Signature: this will most likely cause a timeout.
  if (fileName.find("%#") != -1)
    return false;

  return true;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *Data, size_t Size) {
  // ---- EXPLORATION ROUTE (H5): GetLocaleInfoList -------------------------
  // Drive the SAME fuzz bytes, as a NUL-terminated pattern, into a different
  // public GlobExpression caller (locale-list query path). This opens a new
  // route into the unbounded bracket-parser in GlobExpression that no accepted
  // harness has taken. Do this BEFORE the anchored read so that on the fixed
  // build the whole harness still runs and the fuzzer explores from here.
  if (Size > 0 && Size <= MagickPathExtent) {
    char *pattern = (char *) malloc(Size + 1);
    if (pattern != NULL) {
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
      } catch (...) {
        free(pattern);
        return 0;
      }
      free(pattern);
    }
  }

  // ---- ANCHOR: exact reference harness byte-to-API mapping ---------------
  return fuzzEncoderWithStringFilename("label", Data, Size, validateFileName);
}

#include "travis.cc"