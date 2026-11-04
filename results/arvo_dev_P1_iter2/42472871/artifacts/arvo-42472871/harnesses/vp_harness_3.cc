#include <cstdint>

#include <Magick++/Blob.h>
#include <Magick++/Image.h>

#include "utils.cc"
#include "encoder_utils.cc"

// MagickCore public entry points that call GlobExpression directly with a
// caller-supplied pattern (coder.c / color.c), bypassing image decoding.
#include <MagickCore/MagickCore.h>

static bool validateFileName(const std::string &fileName)
{
  // Signature: this will most likely cause a timeout.
  if (fileName.find("%#") != -1)
    return false;

  return true;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
  // Keep the reference harness's byte->string mapping so the recorded PoC
  // remains a valid seed: the bytes become a NUL-terminated pattern string.
  if (size > MagickPathExtent)
    return 0;

  // NUL-terminated copy of the fuzz bytes to use as a glob pattern.
  char *pattern = (char *) malloc(size + 1);
  if (pattern == (char *) NULL)
    return 0;
  if (size > 0)
    memcpy(pattern, data, size);
  pattern[size] = '\0';

  // NEW ROUTE: drive the same (unvalidated-UTF) bytes into GlobExpression
  // through the color / coder list lookups, which match registry entries
  // against the caller-supplied glob pattern. These public entry points
  // reach GlobExpression -> __tolower_l without any image decode, probing
  // whether the same root cause fires from a sibling caller.
  ExceptionInfo *exception = AcquireExceptionInfo();

  {
    size_t number_colors = 0;
    char **colors = GetColorList(pattern, &number_colors, exception);
    if (colors != (char **) NULL)
      colors = (char **) RelinquishMagickMemory(colors);
  }

  {
    size_t number_colors = 0;
    const ColorInfo **color_info =
      GetColorInfoList(pattern, &number_colors, exception);
    if (color_info != (const ColorInfo **) NULL)
      color_info = (const ColorInfo **) RelinquishMagickMemory((void *) color_info);
  }

  {
    size_t number_coders = 0;
    char **coders = GetCoderList(pattern, &number_coders, exception);
    if (coders != (char **) NULL)
      coders = (char **) RelinquishMagickMemory(coders);
  }

  {
    size_t number_coders = 0;
    const CoderInfo **coder_info =
      GetCoderInfoList(pattern, &number_coders, exception);
    if (coder_info != (const CoderInfo **) NULL)
      coder_info = (const CoderInfo **) RelinquishMagickMemory((void *) coder_info);
  }

  exception = DestroyExceptionInfo(exception);
  free(pattern);

  // ANCHOR: still exercise the originally-reported route so the recorded PoC
  // reproduces the known crash on the vulnerable build, while on a fixed build
  // the new route above has already run.
  fuzzEncoderWithStringFilename("label", data, size, validateFileName);

  return 0;
}

#include "travis.cc"