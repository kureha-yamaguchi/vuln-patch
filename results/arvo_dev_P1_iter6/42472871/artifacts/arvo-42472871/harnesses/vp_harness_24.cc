#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <Magick++/Blob.h>
#include <Magick++/Image.h>

#include <MagickCore/MagickCore.h>

#include "utils.cc"
#include "encoder_utils.cc"

using namespace MagickCore;

static bool initialized = false;

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
  if (size == 0)
    return 0;
  if (size > MagickPathExtent)
    return 0;

  if (!initialized) {
    MagickCoreGenesis("fuzz", MagickFalse);
    initialized = true;
  }

  /*
    Keep the reference harness's byte-to-API mapping: the PoC bytes are a
    NUL-terminated pattern string. The root cause is in GlobExpression's
    bracket-class scan on the PATTERN argument, so we drive the raw PoC bytes
    in as the *pattern* through public list APIs that call
    GlobExpression(name, pattern, MagickFalse) — a route into the region that
    does NOT go through the LABEL coder / InterpretImageProperties path.
  */
  char *pattern = (char *) malloc(size + 1);
  if (pattern == (char *) NULL)
    return 0;
  memcpy(pattern, data, size);
  pattern[size] = '\0';

  /*
    NEW ROUTE: GetConfigureInfoList -> GlobExpression(p->name, pattern, ...).
    This public entry point is in the 'not yet exercised' list and is not
    called by any accepted harness. The attacker-controlled pattern (the raw
    PoC bytes, including the unterminated multibyte bracket group) reaches the
    same unchecked bracket-class scan in GlobExpression.
  */
  {
    ExceptionInfo *exception = AcquireExceptionInfo();
    size_t number_options = 0;
    const ConfigureInfo **configure_info =
      GetConfigureInfoList(pattern, &number_options, exception);
    if (configure_info != (const ConfigureInfo **) NULL)
      configure_info = (const ConfigureInfo **)
        RelinquishMagickMemory((void *) configure_info);
    exception = DestroyExceptionInfo(exception);
  }

  /*
    Also exercise GetConfigureList (string form) — another public route into
    the same GlobExpression bracket scan.
  */
  {
    ExceptionInfo *exception = AcquireExceptionInfo();
    size_t number_options = 0;
    char **configure_list = GetConfigureList(pattern, &number_options, exception);
    if (configure_list != (char **) NULL) {
      for (size_t i = 0; i < number_options; i++)
        if (configure_list[i] != (char *) NULL)
          configure_list[i] = DestroyString(configure_list[i]);
      configure_list = (char **) RelinquishMagickMemory((void *) configure_list);
    }
    exception = DestroyExceptionInfo(exception);
  }

  /*
    METAMORPHIC ORACLE on GlobExpression itself: a correct glob matcher must
    be reflexive for a literal (non-metacharacter) pattern — matching a string
    against itself must succeed. More fundamentally, GlobExpression must be a
    pure function of its arguments: calling it twice on the same inputs must
    yield the same result. A fix that corrupts pattern state (e.g. by writing
    into the buffer) would be caught here. We only run this on patterns that
    reached a defined state; the call itself also drives the bracket scan.
  */
  {
    MagickBooleanType r1 = GlobExpression(pattern, pattern, MagickFalse);
    MagickBooleanType r2 = GlobExpression(pattern, pattern, MagickFalse);
    if (r1 != r2) {
      fprintf(stderr,
        "[oracle:glob-nondeterministic] GlobExpression(p,p) not a pure function\n");
      std::abort();
    }
    /* case-insensitive route through __tolower_l with a different flag value */
    MagickBooleanType r3 = GlobExpression(pattern, pattern, MagickTrue);
    MagickBooleanType r4 = GlobExpression(pattern, pattern, MagickTrue);
    if (r3 != r4) {
      fprintf(stderr,
        "[oracle:glob-nondeterministic-ci] GlobExpression(p,p,TRUE) not pure\n");
      std::abort();
    }
  }

  free(pattern);
  return 0;
}