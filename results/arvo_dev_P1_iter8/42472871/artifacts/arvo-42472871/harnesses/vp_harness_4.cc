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

// Public MagickCore API for the H5 locale-list query route.
#include <MagickCore/MagickCore.h>

// Drive the fuzz bytes, as a NUL-terminated pattern, straight into
// GetLocaleInfoList -> GlobExpression. This is a sibling call site of the
// crashing GlobExpression bracket parser, reached through a different public
// listing entry point (not an image coder) than the original PoC path.
// The fuzzer owns the whole pattern byte range (no clamping, no re-encoding).

static void ensureInit()
{
  static bool initialized = false;
  if (!initialized)
  {
    MagickCoreGenesis((char *) NULL, MagickFalse);
    initialized = true;
  }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
  ensureInit();

  // Copy the raw fuzz bytes into a NUL-terminated pattern string.
  // The '[' / ']' / '-' / '\' and multibyte bytes in the input directly
  // control the bracket-expression walk inside GlobExpression.
  char *pattern = (char *) malloc(size + 1);
  if (pattern == (char *) NULL)
    return 0;
  if (size > 0)
    memcpy(pattern, data, size);
  pattern[size] = '\0';

  ExceptionInfo *exception = AcquireExceptionInfo();

  // ---- H5: locale-list query path ----
  // GetLocaleInfoList(pattern,&n,exception) iterates the locale splay tree and
  // calls GlobExpression(p->tag, pattern, MagickFalse) for each entry, running
  // the same unbounded bracket parser against attacker-controlled bytes.
  try
  {
    size_t number_messages = 0;
    const LocaleInfo **messages =
      GetLocaleInfoList(pattern, &number_messages, exception);
    if (messages != (const LocaleInfo **) NULL)
      messages = (const LocaleInfo **) RelinquishMagickMemory((void *) messages);
  }
  catch (...)
  {
    exception = DestroyExceptionInfo(exception);
    free(pattern);
    return 0;
  }

  exception = DestroyExceptionInfo(exception);
  free(pattern);
  return 0;
}