#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <Magick++/Blob.h>
#include <Magick++/Image.h>

#include "utils.cc"
#include "encoder_utils.cc"

// Pull in the MagickCore C API we route through. These are public
// MagickCore headers reachable from the project's OSS-Fuzz include path.
#include <MagickCore/MagickCore.h>

using namespace MagickCore;

// Sibling route into the GlobExpression -> __tolower_l region.
//
// The recorded crash walks:
//   Image::read -> ReadImage -> ReadLABELImage -> InterpretImageProperties
//     -> GlobExpression -> __tolower_l
//
// Here we open a DIFFERENT public route into the SAME root cause:
// GlobExpression is also called directly by GetConfigureInfoList /
// GetConfigureList / GetColorInfoList / GetCoderInfoList, which take an
// attacker-controlled *pattern* string and glob-match it against config
// entries. That pattern reaches GlobExpression's '[' bracket parser and the
// case-insensitive LocaleLowercase/__tolower_l path with the same malformed
// multibyte/bracket expressions that trigger the original SEGV.
//
// We feed the fuzzed bytes as the glob pattern (same bytes-to-string mapping
// as the reference harness: raw bytes, no re-encoding, NUL-terminated), so
// the seeded PoC "%[#]%[*....]" exercises the bracket parser here too.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
  // Match the reference harness bound so the PoC stays valid as a seed.
  if (size > MagickPathExtent)
    return 0;

  // Build a NUL-terminated pattern string from the raw bytes.
  char *pattern = (char *) malloc(size + 1);
  if (pattern == (char *) NULL)
    return 0;
  if (size != 0)
    memcpy(pattern, data, size);
  pattern[size] = '\0';

  ExceptionInfo *exception = AcquireExceptionInfo();

  // Route 1: GetConfigureInfoList -> GlobExpression(name, pattern, ...)
  // This drives the fuzzed pattern straight into the bracket/multibyte
  // parser that owns the __tolower_l fault, with MagickTrue case-insensitive
  // matching (the path through LocaleLowercase/__tolower_l).
  {
    size_t number_options = 0;
    const ConfigureInfo **configure_list =
      GetConfigureInfoList(pattern, &number_options, exception);
    if (configure_list != (const ConfigureInfo **) NULL)
      configure_list = (const ConfigureInfo **)
        RelinquishMagickMemory((void *) configure_list);
  }

  // Route 2: GetConfigureList -> GlobExpression, a sibling entry returning
  // char** names. Different allocation / iteration, same glob core.
  {
    size_t number_options = 0;
    char **configure_names =
      GetConfigureList(pattern, &number_options, exception);
    if (configure_names != (char **) NULL)
      {
        for (size_t i = 0; i < number_options; i++)
          if (configure_names[i] != (char *) NULL)
            configure_names[i] = DestroyString(configure_names[i]);
        configure_names = (char **) RelinquishMagickMemory((void *) configure_names);
      }
  }

  // Route 3: exercise GlobExpression directly as both pattern and expression,
  // reaching the case-insensitive comparison branch (LocaleLowercase ->
  // __tolower_l) on malformed multibyte content from the other side too.
  {
    const char *expr = (size != 0) ? pattern : "";
    (void) GlobExpression(expr, pattern, MagickTrue);
    (void) GlobExpression(pattern, expr, MagickFalse);
  }

  exception = DestroyExceptionInfo(exception);
  free(pattern);
  return 0;
}

#include "travis.cc"