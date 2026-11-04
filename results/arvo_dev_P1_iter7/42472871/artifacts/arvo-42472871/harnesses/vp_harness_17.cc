#include <cstdint>

#include <Magick++/Blob.h>
#include <Magick++/Image.h>

#include "utils.cc"
#include "encoder_utils.cc"

// Pull in the MagickCore C API so we can take a NEW route into GlobExpression:
// not through ReadImage/InterpretImageProperties (the already-walked path), but
// directly through GetConfigureInfoList, a public entry point that calls
// GlobExpression on the fuzzed pattern. This exercises a region function
// ("GetConfigureInfoList") that no accepted harness calls, while still driving
// the recorded PoC bytes straight into GlobExpression -- the same root cause.
#include <MagickCore/MagickCore.h>

using namespace MagickCore;

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
  // Keep the reference harness's byte-to-API mapping intact for the PoC:
  // the bytes become the string that Magick++ hands to ReadLABELImage, which
  // feeds image_info->filename to InterpretImageProperties -> GlobExpression.
  if (size > MagickPathExtent)
    return 0;

  // Build a NUL-terminated copy of the fuzz bytes; this is the "pattern" that
  // reaches GlobExpression along every route below.
  char *pattern = (char *) malloc(size + 1);
  if (pattern == (char *) NULL)
    return 0;
  if (size != 0)
    memcpy(pattern, data, size);
  pattern[size] = '\0';

  // -------------------------------------------------------------------------
  // NEW ROUTE: drive the SAME fuzzed bytes into GlobExpression through the
  // configure-list public API, which no accepted harness exercises. This is a
  // genuinely different call path to the crash-named GlobExpression frame.
  // -------------------------------------------------------------------------
  {
    ExceptionInfo *exception = AcquireExceptionInfo();

    size_t number_options = 0;
    const ConfigureInfo **configure_list =
      GetConfigureInfoList(pattern, &number_options, exception);
    if (configure_list != (const ConfigureInfo **) NULL)
      configure_list = (const ConfigureInfo **)
        RelinquishMagickMemory((void *) configure_list);

    // A second sibling route: the string-returning variant walks the same
    // GlobExpression matching logic over a different data structure.
    size_t number_coders = 0;
    char **coder_list = GetCoderList(pattern, &number_coders, exception);
    if (coder_list != (char **) NULL)
      {
        for (size_t i = 0; i < number_coders; i++)
          if (coder_list[i] != (char *) NULL)
            coder_list[i] = DestroyString(coder_list[i]);
        coder_list = (char **) RelinquishMagickMemory((void *) coder_list);
      }

    exception = DestroyExceptionInfo(exception);
  }

  free(pattern);

  // -------------------------------------------------------------------------
  // ANCHOR: finally feed the exact PoC bytes through the reference harness's
  // own mapping so the recorded seed still reproduces the original path, and
  // so that on the fixed build the whole new-route exploration above runs.
  // -------------------------------------------------------------------------
  return fuzzEncoderWithStringFilename("label", data, size, NULL);
}

#include "travis.cc"