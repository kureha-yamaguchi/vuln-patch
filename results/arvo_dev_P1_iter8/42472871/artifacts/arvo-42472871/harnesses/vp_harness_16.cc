#include <cstdint>

#include <Magick++/Blob.h>
#include <Magick++/Image.h>

#include "utils.cc"
#include "encoder_utils.cc"

// Explore the GetLocaleInfoList route (H5): the same GlobExpression bracket
// parser is reached through the locale-list query path.  We drive the fuzz
// bytes through that sibling API first, then reproduce the anchored PoC path
// (LABEL coder filename -> InterpretImageProperties -> GlobExpression) exactly
// as the reference harness does so the recorded PoC still triggers.

static bool validateFileName(const std::string &fileName)
{
  // Signature: this will most likely cause a timeout.
  if (fileName.find("%#") != -1)
    return false;

  return true;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Explore H5 first: feed the fuzz bytes as a pattern to GetLocaleInfoList,
  // which calls GlobExpression(p->name, pattern, MagickFalse).
  if (size <= MagickPathExtent)
  {
    char *pattern = (char *) malloc(size + 1);
    if (pattern != (char *) NULL)
    {
      memcpy(pattern, data, size);
      pattern[size] = '\0';

      MagickCore::ExceptionInfo *exception = MagickCore::AcquireExceptionInfo();
      size_t number_messages = 0;
      try {
        const MagickCore::LocaleInfo **messages =
          MagickCore::GetLocaleInfoList(pattern, &number_messages, exception);
        if (messages != (const MagickCore::LocaleInfo **) NULL)
          messages = (const MagickCore::LocaleInfo **)
            MagickCore::RelinquishMagickMemory((void *) messages);
      } catch (...) {
      }
      exception = MagickCore::DestroyExceptionInfo(exception);
      free(pattern);
    }
  }

  // Anchor: reproduce the reference harness byte-to-API mapping exactly so the
  // recorded PoC still drives the LABEL coder path into GlobExpression.
  return fuzzEncoderWithStringFilename("label", data, size, validateFileName);
}

#include "travis.cc"