#include <cstdint>
#include <Magick++/Blob.h>
#include <Magick++/Image.h>
#include "utils.cc"
#include "encoder_utils.cc"
#include "travis.cc"

// Reach GlobExpression (and thus __tolower_l) through the H2 parallel site:
// GetLogInfoList(pattern, &n, exception), which calls
// GlobExpression(p->name, pattern, MagickFalse) with a caller-supplied pattern.
// The MagickCore listing API is declared in Magick++/Image.h's transitive
// includes (MagickCore/MagickCore.h); we call it via the C API.

#include <MagickCore/MagickCore.h>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Bound the pattern size the same spirit as the reference harness.
  if (size > MagickPathExtent)
    return 0;

  // Initialise the library once.
  static bool initialized = false;
  if (!initialized) {
    try {
      MagickCore::MagickCoreGenesis((char *) NULL, MagickCore::MagickFalse);
    } catch (...) {
      return 0;
    }
    initialized = true;
  }

  // Carve a NUL-terminated pattern string from the whole fuzz input.
  // The fuzzer owns every pattern byte; do not clamp '[' , ']' , '-' , '\\'
  // or multibyte sequences out of it.
  char *pattern = (char *) malloc(size + 1);
  if (pattern == NULL)
    return 0;
  if (size > 0)
    memcpy(pattern, data, size);
  pattern[size] = '\0';

  try {
    MagickCore::ExceptionInfo *exception = MagickCore::AcquireExceptionInfo();

    size_t number_preferences = 0;
    const MagickCore::LogInfo **list =
      MagickCore::GetLogInfoList(pattern, &number_preferences, exception);

    if (list != (const MagickCore::LogInfo **) NULL)
      list = (const MagickCore::LogInfo **)
        MagickCore::RelinquishMagickMemory((void *) list);

    exception = MagickCore::DestroyExceptionInfo(exception);
  } catch (...) {
    free(pattern);
    return 0;
  }

  free(pattern);
  return 0;
}