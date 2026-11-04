#include <cstdint>

#include <Magick++/Blob.h>
#include <Magick++/Image.h>

#include "utils.cc"
#include "encoder_utils.cc"

// Pull in the MagickCore names we call for the exploration route.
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
  // ---- EXPLORATION ROUTE (H5): GetLocaleInfoList -----------------------
  // Drive the SAME fuzz bytes into GlobExpression via a different public
  // listing entry point before the anchored Magick++ read.  The pattern
  // string is the attacker-controlled glob pattern that GlobExpression's
  // bracket parser walks; a truncated/malformed multibyte "[...]" here
  // walks off the end identically to the LABEL-coder path.
  if (size <= MagickPathExtent)
  {
    char *pattern = (char *) malloc(size + 1);
    if (pattern != NULL)
    {
      memcpy(pattern, data, size);
      pattern[size] = '\0';

      ExceptionInfo *exception = MagickCore::AcquireExceptionInfo();
      size_t number_messages = 0;
      const MagickCore::LocaleInfo **messages =
        MagickCore::GetLocaleInfoList(pattern, &number_messages, exception);
      if (messages != (const MagickCore::LocaleInfo **) NULL)
        messages = (const MagickCore::LocaleInfo **)
          MagickCore::RelinquishMagickMemory((void *) messages);
      exception = MagickCore::DestroyExceptionInfo(exception);

      free(pattern);
    }
  }

  // ---- ANCHOR: exact reference harness byte-to-API mapping --------------
  return fuzzEncoderWithStringFilename("label", data, size, validateFileName);
}

#include "travis.cc"