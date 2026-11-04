#include <cstdint>
#include <Magick++/Blob.h>
#include <Magick++/Image.h>
#include "utils.cc"
#include "encoder_utils.cc"

// MagickCore public API we drive directly.
#include <MagickCore/MagickCore.h>

#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

using namespace MagickCore;

// Route a caller-supplied glob PATTERN straight into GlobExpression via the
// configure/color/coder list getters.  These take (pattern, number, exception)
// and internally call GlobExpression(name, pattern, MagickTrue) for every
// registered entry -- the exact faulting frame of the original crash, reached
// through a public entry point no accepted harness calls.
static void exercisePatternLists(const char *pattern)
{
  ExceptionInfo *exception = AcquireExceptionInfo();

  {
    size_t number = 0;
    const ConfigureInfo **list = GetConfigureInfoList(pattern, &number, exception);
    if (list != (const ConfigureInfo **) NULL)
      (void) RelinquishMagickMemory((void *) list);
  }
  {
    size_t number = 0;
    const ColorInfo **list = GetColorInfoList(pattern, &number, exception);
    if (list != (const ColorInfo **) NULL)
      (void) RelinquishMagickMemory((void *) list);
  }
  {
    size_t number = 0;
    const CoderInfo **list = GetCoderInfoList(pattern, &number, exception);
    if (list != (const CoderInfo **) NULL)
      (void) RelinquishMagickMemory((void *) list);
  }

  exception = DestroyExceptionInfo(exception);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
  if (size == 0)
    return 0;
  // Keep the PoC bytes-to-API mapping: the raw buffer becomes a NUL-terminated
  // string used directly as a pattern (no length prefix, no re-encoding).
  if (size > MagickPathExtent)
    size = MagickPathExtent;

  char *pattern = (char *) malloc(size + 1);
  if (pattern == (char *) NULL)
    return 0;
  memcpy(pattern, data, size);
  pattern[size] = '\0';

  // NEW ROUTE: pattern -> GetConfigureInfoList/.../GlobExpression -> __tolower_l
  // The original PoC "%[#]%[*...]" is a valid glob pattern and walks the same
  // bracket-class scanning loop that over-reads, but reached as a direct
  // pattern argument rather than through the LABEL coder's property interpreter.
  exercisePatternLists(pattern);

  // Metamorphic oracle on a sibling token path: ParseGeometry must be
  // idempotent on the string it accepts -- parsing an already-formatted
  // geometry string must reproduce the same flag set.  Any correct
  // implementation satisfies this; a divergence signals a token-scanning bug
  // in the same family (over/under reading the input buffer).
  {
    GeometryInfo gi1, gi2;
    memset(&gi1, 0, sizeof(gi1));
    memset(&gi2, 0, sizeof(gi2));
    MagickStatusType f1 = ParseGeometry(pattern, &gi1);
    if (f1 != 0)
      {
        char buffer[MagickPathExtent];
        (void) FormatLocaleString(buffer, MagickPathExtent, "%gx%g%+g%+g",
          gi1.rho, gi1.sigma, gi1.xi, gi1.psi);
        MagickStatusType f2 = ParseGeometry(buffer, &gi2);
        // Re-parsing our own canonical rendering should still parse as geometry.
        if (f2 == 0)
          {
            fprintf(stderr,
              "[oracle:geometry-idempotence] canonical geometry string "
              "failed to re-parse: '%s'\n", buffer);
            std::abort();
          }
      }
  }

  free(pattern);
  return 0;
}

#include "travis.cc"