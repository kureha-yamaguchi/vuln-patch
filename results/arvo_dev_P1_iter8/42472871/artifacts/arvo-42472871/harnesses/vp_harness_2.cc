#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <MagickCore/MagickCore.h>

// H3: Drive the fuzz bytes directly into GetConfigureInfoList as the
// glob `pattern`, so the vulnerable bracket parser in GlobExpression walks
// the attacker-controlled pattern through a configure-list query path that
// no existing harness reaches. This is a distinct ROUTE into the same
// faulting helper (GlobExpression -> __tolower_l) than the LABEL/InterpretImageProperties
// path the recorded PoC used.

static void EnsureInit()
{
  static bool initialized = false;
  if (!initialized) {
    MagickCoreGenesis((char *) NULL, MagickFalse);
    initialized = true;
  }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
  EnsureInit();

  // Keep the pattern bounded like the reference harness bounds its filename.
  if (size > MagickPathExtent)
    return 0;

  // Build a NUL-terminated pattern from the raw fuzz bytes (no re-encoding;
  // same bytes-to-string mapping the PoC relies on).
  char *pattern = (char *) malloc(size + 1);
  if (pattern == (char *) NULL)
    return 0;
  if (size != 0)
    memcpy(pattern, data, size);
  pattern[size] = '\0';

  ExceptionInfo *exception = AcquireExceptionInfo();

  size_t number_options = 0;
  const ConfigureInfo **list = (const ConfigureInfo **) NULL;

  // Primary route: configure-list query path feeds our pattern into
  // GlobExpression's unguarded bracket parser.
  list = GetConfigureInfoList(pattern, &number_options, exception);
  if (list != (const ConfigureInfo **) NULL)
    list = (const ConfigureInfo **) RelinquishMagickMemory((void *) list);

  // Sibling listing entry points that reach the same GlobExpression helper
  // over different backing containers (splay tree / linked list), exercising
  // the identical bracket/range/escape walk on the same attacker pattern.
  {
    size_t n = 0;
    const CoderInfo **coders = GetCoderInfoList(pattern, &n, exception);
    if (coders != (const CoderInfo **) NULL)
      coders = (const CoderInfo **) RelinquishMagickMemory((void *) coders);
  }
  {
    size_t n = 0;
    const ColorInfo **colors = GetColorInfoList(pattern, &n, exception);
    if (colors != (const ColorInfo **) NULL)
      colors = (const ColorInfo **) RelinquishMagickMemory((void *) colors);
  }

  exception = DestroyExceptionInfo(exception);
  free(pattern);
  return 0;
}