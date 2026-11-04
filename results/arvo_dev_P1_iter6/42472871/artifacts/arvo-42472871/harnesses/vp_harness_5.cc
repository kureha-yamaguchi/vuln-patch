#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <Magick++/Blob.h>
#include <Magick++/Image.h>

// Reach the MagickCore C API directly for the parallel GlobExpression caller.
#include <MagickCore/MagickCore.h>

#include "utils.cc"
#include "encoder_utils.cc"

// Initialise the library exactly once (Magick++ Image construction pulls in
// MagickCoreGenesis via the first-use path, but we also ensure the type cache
// is warm by touching GetTypeInfoList with a trivial pattern).
static bool g_initialized = false;

static void ensureInit()
{
  if (g_initialized)
    return;
  g_initialized = true;
  // Touching a Magick++ Image forces MagickCore genesis / coder registration.
  try {
    Magick::Image warm;
    (void)warm;
  } catch (...) {
  }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
  ensureInit();

  // Keep the recorded PoC a valid seed: build a NUL-terminated string straight
  // from the fuzz bytes, with no re-encoding or length prefix. This is the
  // "pattern" the library will index through GlobExpression's bracket scan.
  if (size > MagickPathExtent)
    return 0;

  char *pattern = (char *) malloc(size + 1);
  if (pattern == NULL)
    return 0;
  if (size != 0)
    memcpy(pattern, data, size);
  pattern[size] = '\0';

  // ---- NEW ROUTE (H5): type/font lookup variant -------------------------
  // GetTypeInfoList / GetTypeList iterate the type cache calling
  //   GlobExpression(p->name, pattern, MagickFalse)
  // for every font entry. The attacker-controlled `pattern` is fed straight
  // into the same unterminated-bracket scan that faulted in the PoC, but via
  // a completely different public entry point than the LABEL-coder path.
  ExceptionInfo *exception = AcquireExceptionInfo();

  // Path A: structured info list (returns TypeInfo** — do not free entries
  // the library owns; the returned array itself is relinquishable).
  {
    size_t number_fonts = 0;
    const TypeInfo **fonts = GetTypeInfoList(pattern, &number_fonts, exception);
    if (fonts != (const TypeInfo **) NULL)
      fonts = (const TypeInfo **) RelinquishMagickMemory((void *) fonts);
  }

  // Path B: string list form (returns char** of matching names). Different
  // allocation/return machinery, same GlobExpression(pattern) comparison per
  // node — a second way to hit the bracket overrun at this site.
  {
    size_t number_fonts = 0;
    char **names = GetTypeList(pattern, &number_fonts, exception);
    if (names != (char **) NULL)
      {
        for (size_t i = 0; i < number_fonts; i++)
          if (names[i] != (char *) NULL)
            names[i] = DestroyString(names[i]);
        names = (char **) RelinquishMagickMemory((void *) names);
      }
  }

  exception = DestroyExceptionInfo(exception);

  free(pattern);
  return 0;
}

#include "travis.cc"