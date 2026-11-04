#include <cstdint>

#include <Magick++/Blob.h>
#include <Magick++/Image.h>

#include "utils.cc"
#include "encoder_utils.cc"

// Pull in the MagickCore listing API (GetLocaleInfoList and friends) so we can
// drive the same bytes through a different GlobExpression caller than the PoC's
// InterpretImageProperties path. These names live in MagickCore and are brought
// into scope by the Magick++ headers above.
using MagickCore::ExceptionInfo;
using MagickCore::LocaleInfo;

static bool validateFileName(const std::string &fileName)
{
  // Signature: this will most likely cause a timeout.
  if (fileName.find("%#") != -1)
    return false;

  return true;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // ---- EXPLORATION ROUTE (H5): GetLocaleInfoList ----
  // Drive the fuzz bytes, as a NUL-terminated pattern, into GetLocaleInfoList,
  // which calls GlobExpression(p->tag, pattern, MagickFalse) over the locale
  // splay tree. This is a different public GlobExpression caller than the PoC's
  // InterpretImageProperties/LABEL path, so it opens a new route into the same
  // unbounded bracket-expression parser. Do this BEFORE the anchored call, so on
  // the fixed build the whole harness runs and the fuzzer explores from here.
  if (size <= MagickPathExtent) {
    char *pattern = (char *) malloc(size + 1);
    if (pattern != NULL) {
      if (size > 0)
        memcpy(pattern, data, size);
      pattern[size] = '\0';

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

  // ---- ANCHOR: reference harness byte-to-API mapping, verbatim ----
  return fuzzEncoderWithStringFilename("label", data, size, validateFileName);
}

#include "travis.cc"