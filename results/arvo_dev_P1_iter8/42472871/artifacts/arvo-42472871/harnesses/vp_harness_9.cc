#include <cstdint>

#include <Magick++/Blob.h>
#include <Magick++/Image.h>

#include "utils.cc"
#include "encoder_utils.cc"

// Pull in the MagickCore C API for the sibling list-query route (H5).
#include <MagickCore/MagickCore.h>

using namespace MagickCore;

// Exploration route H5: GetLocaleInfoList feeds a caller-supplied pattern
// directly into GlobExpression's unbounded bracket parser, the same helper
// that faults in the recorded PoC. We drive the fuzz bytes through that
// sibling path FIRST, then reproduce the anchored LABEL-coder path exactly
// the way the reference harness does so the recorded PoC still triggers.

static bool validateFileName(const std::string &fileName)
{
  // Signature: this will most likely cause a timeout.
  if (fileName.find("%#") != -1)
    return false;

  return true;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
  // ---- Sibling route (H5): drive the SAME bytes as a glob pattern into
  // GetLocaleInfoList -> GlobExpression -> __tolower_l. -----------------
  if (size <= MagickPathExtent)
  {
    char *pattern = (char *) malloc(size + 1);
    if (pattern != NULL)
    {
      if (size > 0)
        memcpy(pattern, data, size);
      pattern[size] = '\0';

      try
      {
        ExceptionInfo *exception = AcquireExceptionInfo();
        if (exception != (ExceptionInfo *) NULL)
        {
          size_t number_messages = 0;
          const LocaleInfo **messages =
            GetLocaleInfoList(pattern, &number_messages, exception);
          if (messages != (const LocaleInfo **) NULL)
            messages = (const LocaleInfo **)
              RelinquishMagickMemory((void *) messages);

          // Also exercise two more never-covered list-query callers of
          // GlobExpression, so a fix that only hardens one call site still
          // leaves these reachable through this harness.
          size_t number_colors = 0;
          char **colors = GetColorList(pattern, &number_colors, exception);
          if (colors != (char **) NULL)
          {
            for (size_t i = 0; i < number_colors; i++)
              if (colors[i] != (char *) NULL)
                colors[i] = DestroyString(colors[i]);
            colors = (char **) RelinquishMagickMemory((void *) colors);
          }

          size_t number_coders = 0;
          char **coders = GetCoderList(pattern, &number_coders, exception);
          if (coders != (char **) NULL)
          {
            for (size_t i = 0; i < number_coders; i++)
              if (coders[i] != (char *) NULL)
                coders[i] = DestroyString(coders[i]);
            coders = (char **) RelinquishMagickMemory((void *) coders);
          }

          exception = DestroyExceptionInfo(exception);
        }
      }
      catch (...)
      {
        free(pattern);
        return 0;
      }

      free(pattern);
    }
  }

  // ---- Anchor: reproduce the recorded PoC path EXACTLY as the reference
  // harness does (LABEL coder, filename-as-text, same byte mapping). ----
  return fuzzEncoderWithStringFilename("label", data, size, validateFileName);
}

#include "travis.cc"