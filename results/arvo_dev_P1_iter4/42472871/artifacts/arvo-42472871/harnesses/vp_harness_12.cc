#include <cstdint>
#include <Magick++/Blob.h>
#include <Magick++/Image.h>
#include "utils.cc"
#include "encoder_utils.cc"
#include "travis.cc"

#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>

// H3: GlobExpression reached through the info-list "pattern" APIs, with no
// image decode. The fuzzer owns the whole glob pattern, built from (Data, Size)
// exactly the way the reference label harness builds its filename. Bracket
// expressions and malformed UTF-8 inside them go straight into GlobExpression's
// '[' range walk and its trailing-']' scene-detection branch.

static void freeStringList(char **list, size_t n)
{
  if (list == (char **) NULL)
    return;
  for (size_t i = 0; i < n; i++)
    if (list[i] != (char *) NULL)
      list[i] = (char *) RelinquishMagickMemory(list[i]);
  (void) RelinquishMagickMemory(list);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *Data, size_t Size)
{
  static bool initialized = false;
  if (!initialized) {
    InitializeMagick((const char *) NULL);
    initialized = true;
  }

  // Keep the same bytes-to-string mapping as the reference harness.
  if (Size > MagickPathExtent)
    return 0;

  // Carve: use the first byte to pick which listing API receives the pattern,
  // and hand the remainder (the full bracket glob) directly to GlobExpression
  // via that public entry point.
  const uint8_t selector = (Size > 0) ? Data[0] : 0;
  const uint8_t *patBytes = (Size > 1) ? Data + 1 : Data;
  size_t patSize = (Size > 1) ? Size - 1 : 0;

  std::string pattern(reinterpret_cast<const char *>(patBytes), patSize);

  ExceptionInfo *exception = AcquireExceptionInfo();

  // Route the identical pattern through several pattern-taking listing APIs.
  // Each one calls GlobExpression(entry_name, pattern, ...) on names it owns,
  // so the malformed bracket pattern drives the unchecked '[' walk without any
  // image container. Pass the raw fuzzer range as the pattern (no clamping).
  switch (selector % 5) {
    case 0: {
      size_t number_coders = 0;
      const CoderInfo **coders = GetCoderInfoList(pattern.c_str(),
        &number_coders, exception);
      if (coders != (const CoderInfo **) NULL)
        (void) RelinquishMagickMemory((void *) coders);
      break;
    }
    case 1: {
      size_t number_coders = 0;
      char **coders = GetCoderList(pattern.c_str(), &number_coders, exception);
      freeStringList(coders, number_coders);
      break;
    }
    case 2: {
      size_t number_colors = 0;
      const ColorInfo **colors = GetColorInfoList(pattern.c_str(),
        &number_colors, exception);
      if (colors != (const ColorInfo **) NULL)
        (void) RelinquishMagickMemory((void *) colors);
      break;
    }
    case 3: {
      size_t number_colors = 0;
      char **colors = GetColorList(pattern.c_str(), &number_colors, exception);
      freeStringList(colors, number_colors);
      break;
    }
    default: {
      size_t number_options = 0;
      const ConfigureInfo **config = GetConfigureInfoList(pattern.c_str(),
        &number_options, exception);
      if (config != (const ConfigureInfo **) NULL)
        (void) RelinquishMagickMemory((void *) config);
      break;
    }
  }

  // Also exercise the raw public primitive directly against the same pattern,
  // so the bracket/scene-detection branch and the range walk are hit even when
  // the listing entry-name set is empty.  GlobExpression is a public export.
  {
    // Vary the matched-against expression from the trailing fuzz bytes so the
    // range-compare path (which advances the pattern pointer by UTF octets) is
    // reached with controlled expression bytes, not just empty names.
    std::string expr;
    if (Size >= 2)
      expr.assign(reinterpret_cast<const char *>(Data), (Size < 4) ? Size : 4);
    (void) GlobExpression(expr.c_str(), pattern.c_str(), MagickTrue);
    (void) GlobExpression(expr.c_str(), pattern.c_str(), MagickFalse);
  }

  exception = DestroyExceptionInfo(exception);
  return 0;
}