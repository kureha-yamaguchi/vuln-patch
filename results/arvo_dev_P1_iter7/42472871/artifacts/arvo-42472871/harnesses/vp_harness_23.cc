#include <cstdint>
#include <Magick++/Blob.h>
#include <Magick++/Image.h>
#include "utils.cc"
#include "encoder_utils.cc"

// MagickCore headers for the direct-into-region route.
#include <MagickCore/MagickCore.h>

using namespace MagickCore;

// NEW ROUTE:
// The reference harness reaches GlobExpression indirectly via
//   Image::read -> ReadImage -> ReadLABELImage -> InterpretImageProperties -> GlobExpression.
// This harness instead drives the SAME fuzzed pattern bytes directly into
// GlobExpression through the *List enumerator APIs (GetCoderList / GetColorList /
// GetCoderInfoList / GetColorInfoList / GetConfigureInfoList). Those functions each
// call GlobExpression(name, pattern, MagickFalse) internally for every registry
// entry, so a malformed UTF-8 pattern (the root cause: GlobExpression walking past
// the end of the pattern string into __tolower_l) is exercised along a completely
// different public entry path than the label coder.
//
// We also call GlobExpression directly (another route that no label-decoder path
// takes) to probe the same root-cause assumption that the pattern is well-formed
// NUL-terminated UTF-8.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size == 0)
    return 0;

  // Bound the pattern similarly to the reference harness.
  if (size > MagickPathExtent)
    size = MagickPathExtent;

  // Carve a NUL-terminated pattern string straight from the fuzzed bytes.
  char *pattern = (char *) malloc(size + 1);
  if (pattern == (char *) NULL)
    return 0;
  memcpy(pattern, data, size);
  pattern[size] = '\0';

  ExceptionInfo *exception = AcquireExceptionInfo();

  // ---- Route 1: GetCoderList drives GlobExpression over the coder registry. ----
  {
    size_t number_coders = 0;
    char **list = GetCoderList(pattern, &number_coders, exception);
    if (list != (char **) NULL) {
      for (size_t i = 0; i < number_coders; i++)
        if (list[i] != (char *) NULL)
          list[i] = DestroyString(list[i]);
      list = (char **) RelinquishMagickMemory(list);
    }
  }

  // ---- Route 2: GetColorList drives GlobExpression over the color registry. ----
  {
    size_t number_colors = 0;
    char **list = GetColorList(pattern, &number_colors, exception);
    if (list != (char **) NULL) {
      for (size_t i = 0; i < number_colors; i++)
        if (list[i] != (char *) NULL)
          list[i] = DestroyString(list[i]);
      list = (char **) RelinquishMagickMemory(list);
    }
  }

  // ---- Route 3: GetCoderInfoList (the Info variant, different allocation). ----
  {
    size_t number_coders = 0;
    const CoderInfo **list = GetCoderInfoList(pattern, &number_coders, exception);
    if (list != (const CoderInfo **) NULL)
      list = (const CoderInfo **) RelinquishMagickMemory((void *) list);
  }

  // ---- Route 4: GetColorInfoList (another Info variant). ----
  {
    size_t number_colors = 0;
    const ColorInfo **list = GetColorInfoList(pattern, &number_colors, exception);
    if (list != (const ColorInfo **) NULL)
      list = (const ColorInfo **) RelinquishMagickMemory((void *) list);
  }

  // ---- Route 5: GetConfigureList drives GlobExpression over the config registry. ----
  {
    size_t number_options = 0;
    char **list = GetConfigureList(pattern, &number_options, exception);
    if (list != (char **) NULL) {
      for (size_t i = 0; i < number_options; i++)
        if (list[i] != (char *) NULL)
          list[i] = DestroyString(list[i]);
      list = (char **) RelinquishMagickMemory(list);
    }
  }

  // ---- Route 6: direct GlobExpression calls, both case modes, with the
  //      fuzzed pattern as both the matched expression and the pattern. This
  //      hits the exact crash frame with no coder in the middle. ----
  (void) GlobExpression("JPEG", pattern, MagickFalse);
  (void) GlobExpression("JPEG", pattern, MagickTrue);
  (void) GlobExpression(pattern, pattern, MagickFalse);
  (void) GlobExpression("", pattern, MagickTrue);

  // ---- Metamorphic oracle: case-insensitive matching must be a superset of
  //      case-sensitive matching for the same operands. Any correct glob
  //      implementation that matches case-sensitively must also match when
  //      case is ignored. A fix that mangles the pattern walk could break this
  //      invariant without crashing. Guard the empty/'*' trivial cases. ----
  if (size > 0 && pattern[0] != '*') {
    static const char *exprs[] = { "JPEG", "jpeg", "0123456789", "label" };
    for (size_t e = 0; e < sizeof(exprs) / sizeof(exprs[0]); e++) {
      MagickBooleanType cs = GlobExpression(exprs[e], pattern, MagickFalse);
      MagickBooleanType ci = GlobExpression(exprs[e], pattern, MagickTrue);
      if (cs != MagickFalse && ci == MagickFalse) {
        fprintf(stderr,
          "[oracle:glob-case] case-sensitive match but case-insensitive miss\n");
        std::abort();
      }
    }
  }

  exception = DestroyExceptionInfo(exception);
  free(pattern);
  return 0;
}