#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <Magick++/Blob.h>
#include <Magick++/Image.h>

#include "utils.cc"
#include "encoder_utils.cc"

// Reach the glob-expression root cause through a DIFFERENT set of public
// entry points than the LABEL/ReadImage path: the registry list queries
// (GetCoderList, GetColorList, GetConfigureList, GetCoderInfoList,
// GetColorInfoList) all forward the caller-supplied pattern straight into
// GlobExpression().  That is the same faulting function the original PoC
// reached, but via MagickCore/coder.c / color.c / configure.c rather than
// coders/label.c -> property.c, giving a distinct crash stack and calling
// public functions none of the LABEL harnesses drive the pattern through.
extern "C" {
#include <MagickCore/MagickCore.h>
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Match the reference harness's bounds discipline and byte->string mapping:
  // the fuzzed bytes become a NUL-terminated pattern string, no re-encoding.
  if (size > MagickPathExtent)
    return 0;

  // Build a NUL-terminated copy of the raw bytes to use as the glob pattern.
  char *pattern = (char *) malloc(size + 1);
  if (pattern == (char *) NULL)
    return 0;
  if (size != 0)
    memcpy(pattern, data, size);
  pattern[size] = '\0';

  ExceptionInfo *exception = AcquireExceptionInfo();

  // Route 1: coder registry list filtered by the fuzzed glob pattern.
  {
    size_t number_coders = 0;
    char **coders = GetCoderList(pattern, &number_coders, exception);
    if (coders != (char **) NULL) {
      for (size_t i = 0; i < number_coders; i++)
        if (coders[i] != (char *) NULL)
          coders[i] = DestroyString(coders[i]);
      coders = (char **) RelinquishMagickMemory(coders);
    }
  }

  // Route 2: coder info list (different internal list, same GlobExpression call).
  {
    size_t number_coders = 0;
    const CoderInfo **info = GetCoderInfoList(pattern, &number_coders, exception);
    if (info != (const CoderInfo **) NULL)
      info = (const CoderInfo **) RelinquishMagickMemory((void *) info);
  }

  // Route 3: color registry list filtered by the fuzzed glob pattern.
  {
    size_t number_colors = 0;
    char **colors = GetColorList(pattern, &number_colors, exception);
    if (colors != (char **) NULL) {
      for (size_t i = 0; i < number_colors; i++)
        if (colors[i] != (char *) NULL)
          colors[i] = DestroyString(colors[i]);
      colors = (char **) RelinquishMagickMemory(colors);
    }
  }

  // Route 4: color info list (another distinct caller of GlobExpression).
  {
    size_t number_colors = 0;
    const ColorInfo **info = GetColorInfoList(pattern, &number_colors, exception);
    if (info != (const ColorInfo **) NULL)
      info = (const ColorInfo **) RelinquishMagickMemory((void *) info);
  }

  // Route 5: configure registry list, yet another GlobExpression caller.
  {
    size_t number_options = 0;
    char **options = GetConfigureList(pattern, &number_options, exception);
    if (options != (char **) NULL) {
      for (size_t i = 0; i < number_options; i++)
        if (options[i] != (char *) NULL)
          options[i] = DestroyString(options[i]);
      options = (char **) RelinquishMagickMemory(options);
    }
  }

  // Direct exercise of the faulting function itself through its public API,
  // against a benign expression, so the pattern walk runs end to end.
  {
    (void) GlobExpression("JPEG", pattern, MagickFalse);
    (void) GlobExpression("JPEG", pattern, MagickTrue);

    // Metamorphic oracle: GlobExpression is documented to differ only by
    // case folding between the two case_insensitive modes.  For any pattern
    // containing no ASCII letters, case folding cannot change the match, so
    // the two modes MUST agree for ANY correct implementation.  A divergence
    // (that is not a crash) indicates the glob matcher mis-walked the UTF
    // sequence in one mode but not the other -- a symptom of the same
    // pattern-walk root cause this family is about.
    bool has_alpha = false;
    for (size_t i = 0; i < size; i++) {
      unsigned char c = (unsigned char) pattern[i];
      if ((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z')) {
        has_alpha = true;
        break;
      }
    }
    if (!has_alpha) {
      MagickBooleanType s = GlobExpression("0123456789", pattern, MagickFalse);
      MagickBooleanType i = GlobExpression("0123456789", pattern, MagickTrue);
      if (s != i) {
        fprintf(stderr,
          "[oracle:glob-case-invariance] case-insensitive flag changed match "
          "on a letter-free pattern\n");
        std::abort();
      }
    }
  }

  exception = DestroyExceptionInfo(exception);
  free(pattern);
  return 0;
}

#include "travis.cc"