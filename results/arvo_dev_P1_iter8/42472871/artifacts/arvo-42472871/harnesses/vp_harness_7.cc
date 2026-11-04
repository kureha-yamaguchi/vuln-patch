#include <cstdint>

#include <Magick++/Blob.h>
#include <Magick++/Image.h>

#include "utils.cc"
#include "encoder_utils.cc"

// Pull in the MagickCore C API for the sibling route (GetLocaleInfoList).
using namespace MagickCore;

static bool validateFileName(const std::string &fileName)
{
  // Signature: this will most likely cause a timeout.
  if (fileName.find("%#") != std::string::npos)
    return false;

  return true;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
  // Keep the reference harness's byte-to-API mapping EXACTLY so the recorded
  // PoC still anchors on the known crash site via the LABEL coder path.
  // ---- EXPLORE FIRST (sibling route H5: GetLocaleInfoList) ------------------
  // Build a NUL-terminated pattern straight from the fuzz bytes and feed it to
  // GetLocaleInfoList, which routes the attacker pattern into GlobExpression's
  // unbounded bracket parser. The fuzzer owns the pattern bytes entirely; we
  // do not clamp '[' ']' '-' '\\' or multibyte sequences.
  if (size <= MagickPathExtent)
  {
    char *pattern = (char *) malloc(size + 1);
    if (pattern != (char *) NULL)
    {
      if (size > 0)
        memcpy(pattern, data, size);
      pattern[size] = '\0';

      try {
        ExceptionInfo *exception = MagickCore::AcquireExceptionInfo();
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

  // ---- ANCHOR (recorded PoC path through the LABEL coder) -------------------
  return fuzzEncoderWithStringFilename("label", data, size, validateFileName);
}

#include "travis.cc"