#include <cstdint>

#include <Magick++/Blob.h>
#include <Magick++/Image.h>

#include "utils.cc"
#include "encoder_utils.cc"

// Open a NEW route into GlobExpression / the token.c glob matcher that does
// NOT go through the LABEL coder's InterpretImageProperties path.
//
// Root cause: GlobExpression walks the pattern with pointer arithmetic
// (pattern += GetUTFOctets(pattern)) driven by raw UTF octet counts, so a
// truncated/malformed multibyte sequence inside a '[' ... ']' class lets the
// cursor run past the terminating NUL; the dereference in __tolower_l (via the
// case-insensitive LocaleCompare/tolower path) then reads out of bounds.
//
// The accepted set reaches this only through ReadLABELImage. Here we reach the
// same matcher through the public list-query APIs (GetColorList / GetCoderList
// etc.), whose `pattern` argument is fed straight into GlobExpression. That is
// a genuinely different public entry point and call chain into the region.

using namespace MagickCore;

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size == 0)
    return 0;

  // Keep well under MagickPathExtent so the glob pattern itself is the subject,
  // not any upstream length guard.
  if (size > 2048)
    size = 2048;

  // NUL-terminated copy of the fuzzed bytes to use as a glob pattern.
  char *pattern = (char *) malloc(size + 1);
  if (pattern == NULL)
    return 0;
  memcpy(pattern, data, size);
  pattern[size] = '\0';

  ExceptionInfo *exception = AcquireExceptionInfo();

  size_t number = 0;

  // Route 1: color list query — uses GlobExpression(pattern, name, ...).
  {
    char **list = GetColorList(pattern, &number, exception);
    if (list != (char **) NULL)
      {
        for (size_t i = 0; i < number; i++)
          if (list[i] != (char *) NULL)
            list[i] = DestroyString(list[i]);
        list = (char **) RelinquishMagickMemory(list);
      }
  }

  // Route 2: coder list query — another GlobExpression consumer.
  number = 0;
  {
    char **list = GetCoderList(pattern, &number, exception);
    if (list != (char **) NULL)
      {
        for (size_t i = 0; i < number; i++)
          if (list[i] != (char *) NULL)
            list[i] = DestroyString(list[i]);
        list = (char **) RelinquishMagickMemory(list);
      }
  }

  // Route 3: direct GlobExpression invocation, both case-sensitive and
  // case-insensitive (the case-insensitive branch is the one that reaches
  // the tolower path). Match the fuzzed pattern against a handful of
  // expressions so the matcher's inner pattern walk is exercised.
  {
    static const char *expressions[] = {
      "",
      "a",
      "abcdef",
      "image.png",
      "img0001.pcd[2]",
    };
    for (unsigned e = 0; e < sizeof(expressions) / sizeof(expressions[0]); e++)
      {
        (void) GlobExpression(expressions[e], pattern, MagickFalse);
        (void) GlobExpression(expressions[e], pattern, MagickTrue);
      }
  }

  exception = DestroyExceptionInfo(exception);
  free(pattern);
  return 0;
}

#include "travis.cc"