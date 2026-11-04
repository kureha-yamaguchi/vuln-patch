#include <cstdint>
#include <Magick++/Blob.h>
#include <Magick++/Image.h>
#include "utils.cc"
#include "encoder_utils.cc"
#include "travis.cc"

// Reach GlobExpression (and therefore __tolower_l) through a DIFFERENT public
// route than ReadLABELImage/InterpretImageProperties: the *List() lookup APIs
// (GetColorList etc.) feed the fuzzer-controlled pattern straight into
// GlobExpression. These are declared in the MagickCore public headers that
// Magick++/Image.h pulls in transitively, but to be safe about decorations we
// declare the exact signatures we call in an extern "C" block.

#include <MagickCore/MagickCore.h>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
  // Mirror the reference harness's bytes-to-API mapping for the main input so
  // the recorded PoC stays a valid seed: the bytes become a NUL-terminated
  // string that is used directly as a glob pattern.
  if (size > MagickPathExtent)
    return 0;

  // Build a NUL-terminated copy of the fuzzed bytes.
  char *pattern = (char *) malloc(size + 1);
  if (pattern == (char *) NULL)
    return 0;
  if (size != 0)
    memcpy(pattern, data, size);
  pattern[size] = '\0';

  // NEW ROUTE 1: GlobExpression is called by the *List() enumeration APIs with
  // the caller-supplied pattern. This drives the SAME root-cause code
  // (GlobExpression -> __tolower_l over a malformed UTF/glob pattern) but
  // enters through MagickCore::GetColorInfoList / GetCoderInfoList etc. rather
  // than through the LABEL coder's property interpreter. These enumerate the
  // compiled-in resource tables and glob-match each entry against `pattern`.
  {
    using namespace MagickCore;

    ExceptionInfo *exception = AcquireExceptionInfo();

    size_t number_colors = 0;
    const ColorInfo **colors = GetColorInfoList(pattern, &number_colors,
      exception);
    if (colors != (const ColorInfo **) NULL)
      colors = (const ColorInfo **) RelinquishMagickMemory((void *) colors);

    size_t number_coders = 0;
    const CoderInfo **coders = GetCoderInfoList(pattern, &number_coders,
      exception);
    if (coders != (const CoderInfo **) NULL)
      coders = (const CoderInfo **) RelinquishMagickMemory((void *) coders);

    size_t number_options = 0;
    const ConfigureInfo **configs = GetConfigureInfoList(pattern,
      &number_options, exception);
    if (configs != (const ConfigureInfo **) NULL)
      configs = (const ConfigureInfo **) RelinquishMagickMemory(
        (void *) configs);

    // NEW ROUTE 2: IsGlob — a different public consumer of the same
    // token.c glob-classification machinery, exercising the UTF scan over the
    // same malformed pattern.
    (void) IsGlob(pattern);

    // Metamorphic oracle: GlobExpression must be reflexive for any correct
    // implementation — a pattern that is a literal (no glob metacharacters)
    // should match itself. We only assert for patterns IsGlob reports as
    // non-glob literals, so library-rejected / wildcard inputs do not produce
    // false positives.
    if (IsGlob(pattern) == MagickFalse && size != 0)
      {
        MagickBooleanType self_ci =
          GlobExpression(pattern, pattern, MagickTrue);
        MagickBooleanType self_cs =
          GlobExpression(pattern, pattern, MagickFalse);
        // A literal must match itself in both case modes.
        if (self_ci == MagickFalse || self_cs == MagickFalse)
          {
            fprintf(stderr,
              "[oracle:glob-self-match] literal pattern failed to match "
              "itself (ci=%d cs=%d)\n", (int) self_ci, (int) self_cs);
            std::abort();
          }
      }

    exception = DestroyExceptionInfo(exception);
  }

  free(pattern);
  return 0;
}