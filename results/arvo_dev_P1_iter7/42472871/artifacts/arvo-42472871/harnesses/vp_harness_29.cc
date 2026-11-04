#include <cstdint>

#include <Magick++/Blob.h>
#include <Magick++/Image.h>

#include "utils.cc"
#include "encoder_utils.cc"

// Reach the ImageMagick C core directly through MagickCore headers.
#include <MagickCore/MagickCore.h>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Keep the PoC bytes-to-string mapping identical to the reference harness:
  // the fuzzed bytes become a NUL-terminated pattern string, no re-encoding.
  if (size > MagickPathExtent)
    return 0;

  // Carve a NUL-terminated pattern from (data,size). Never assume data is
  // NUL-terminated; copy and terminate ourselves.
  char *pattern = (char *) malloc(size + 1);
  if (pattern == NULL)
    return 0;
  if (size != 0)
    memcpy(pattern, data, size);
  pattern[size] = '\0';

  ExceptionInfo *exception = AcquireExceptionInfo();

  // ROUTE 1 (new): drive the fuzzed pattern directly into GlobExpression via
  // GetConfigureInfoList -- a public *List* entry point that no accepted
  // harness calls. Internally this walks GlobExpression(pattern) over every
  // configure entry, taking the exact ']'/'[' + UTF-octet code path that the
  // original crash blamed, but from a different caller frame than the
  // GetColorList / GetCoderList routes already exercised.
  {
    size_t number_options = 0;
    const ConfigureInfo **configure_info =
      GetConfigureInfoList(pattern, &number_options, exception);
    if (configure_info != (const ConfigureInfo **) NULL)
      configure_info = (const ConfigureInfo **)
        RelinquishMagickMemory((void *) configure_info);
  }

  // ROUTE 1b (new, same entry different accessor): GetConfigureList returns the
  // string list form, re-driving the same pattern through GlobExpression once
  // more with a distinct allocation / comparison path.
  {
    size_t number_options = 0;
    char **list = GetConfigureList(pattern, &number_options, exception);
    if (list != (char **) NULL)
      {
        for (size_t i = 0; i < number_options; i++)
          if (list[i] != (char *) NULL)
            list[i] = DestroyString(list[i]);
        list = (char **) RelinquishMagickMemory((void *) list);
      }
  }

  // ORACLE: GlobExpression is documented to return MagickTrue on an empty
  // pattern and on the literal "*". Any correct implementation must honour
  // these invariants regardless of the fuzzed state; a fix that merely papered
  // over the SEGV without restoring correct termination would break them.
  {
    MagickBooleanType empty_match = GlobExpression("anything", "", MagickFalse);
    if (empty_match != MagickTrue)
      {
        fprintf(stderr,
          "[oracle:glob-empty] GlobExpression(empty pattern) != MagickTrue\n");
        std::abort();
      }
    MagickBooleanType star_match = GlobExpression("anything", "*", MagickFalse);
    if (star_match != MagickTrue)
      {
        fprintf(stderr,
          "[oracle:glob-star] GlobExpression(\"*\") != MagickTrue\n");
        std::abort();
      }
  }

  // ORACLE / metamorphic: GlobExpression must be deterministic -- two calls on
  // identical (expression,pattern) must agree. Drive the fuzzed pattern as the
  // pattern against itself as the expression, exercising the crash code path
  // directly and then checking self-consistency.
  {
    MagickBooleanType a = GlobExpression(pattern, pattern, MagickFalse);
    MagickBooleanType b = GlobExpression(pattern, pattern, MagickFalse);
    if (a != b)
      {
        fprintf(stderr,
          "[oracle:glob-determinism] GlobExpression gave differing results "
          "for identical inputs\n");
        std::abort();
      }
    // case-insensitive variant walks the __tolower_l path explicitly; run it
    // too so the same malformed UTF bytes reach the lowercase conversion.
    (void) GlobExpression(pattern, pattern, MagickTrue);
  }

  exception = DestroyExceptionInfo(exception);
  free(pattern);
  return 0;
}

#include "travis.cc"