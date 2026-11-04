#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <Magick++/Blob.h>
#include <Magick++/Image.h>

// MagickCore public entry points that funnel a user pattern into GlobExpression
#include <MagickCore/MagickCore.h>

// New route: GetConfigureInfoList / GetColorInfoList / GetCoderInfoList all
// call GlobExpression(name, pattern, ...) with the user-supplied pattern.
// None of these are driven with the raw PoC pattern yet, and they reach the
// exact crashing function (token.c GlobExpression -> __tolower_l) along a
// non-coder, non-ReadImage path that the label fuzzer never takes.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Keep the reference harness's bytes-to-string mapping: the PoC bytes are
  // the glob pattern itself, no length prefix, no re-encoding.
  if (size > MagickPathExtent)
    return 0;

  // NUL-terminated copy of the raw fuzz bytes (data is not guaranteed NUL
  // terminated); this string is handed directly as the glob pattern.
  char *pattern = (char *) malloc(size + 1);
  if (pattern == NULL)
    return 0;
  if (size != 0)
    memcpy(pattern, data, size);
  pattern[size] = '\0';

  // MagickCore must be initialised before any of these calls.
  MagickCoreGenesis("encoder_label_fuzzer", MagickFalse);

  ExceptionInfo *exception = AcquireExceptionInfo();

  // ROUTE 1: GetConfigureInfoList -> GlobExpression(name, pattern, ...)
  // This is a distinct public entry point (not in the accepted-call list) that
  // feeds the fuzzed pattern straight into the vulnerable matcher.
  {
    size_t number_options = 0;
    const ConfigureInfo **configure_list =
      GetConfigureInfoList(pattern, &number_options, exception);
    if (configure_list != (const ConfigureInfo **) NULL)
      configure_list = (const ConfigureInfo **)
        RelinquishMagickMemory((void *) configure_list);
  }

  // ROUTE 2: GetConfigureList -> GlobExpression as well, different return path.
  {
    size_t number_options = 0;
    char **configure_names =
      GetConfigureList(pattern, &number_options, exception);
    if (configure_names != (char **) NULL)
      {
        for (size_t i = 0; i < number_options; i++)
          if (configure_names[i] != (char *) NULL)
            configure_names[i] = DestroyString(configure_names[i]);
        configure_names = (char **)
          RelinquishMagickMemory((void *) configure_names);
      }
  }

  // Oracle: GlobExpression must agree with IsGlob about whether a string is a
  // glob pattern in the trivial anchored cases, and must be total (never read
  // past the NUL). We cross-check case-sensitive vs case-insensitive matching
  // of the pattern against itself: any correct matcher returns MagickTrue when
  // an expression equals its own pattern under a literal (no metacharacter)
  // reading. We only assert for patterns with no glob metacharacters, where
  // self-match is unambiguous.
  {
    MagickBooleanType has_meta = MagickFalse;
    for (size_t i = 0; i < size; i++)
      {
        unsigned char c = (unsigned char) pattern[i];
        if (c == '*' || c == '[' || c == ']' || c == '?' ||
            c == '{' || c == '}' || c == '\\')
          {
            has_meta = MagickTrue;
            break;
          }
      }
    if ((has_meta == MagickFalse) && (size > 0))
      {
        MagickBooleanType cs =
          GlobExpression(pattern, pattern, MagickFalse);
        MagickBooleanType ci =
          GlobExpression(pattern, pattern, MagickTrue);
        // A literal pattern matched against itself must succeed in both modes;
        // if they disagree the matcher's casing logic is broken even though no
        // sanitizer would flag it.
        if (cs != ci)
          {
            fprintf(stderr,
              "[oracle:glob-self-case] case-sensitive=%d case-insensitive=%d "
              "for literal self-match\n", (int) cs, (int) ci);
            std::abort();
          }
        if (cs != MagickTrue)
          {
            fprintf(stderr,
              "[oracle:glob-self-match] literal pattern failed to match "
              "itself\n");
            std::abort();
          }
      }
  }

  // ANCHOR: finally drive the same bytes through the originally crashing path,
  // GlobExpression invoked with a bracket/metacharacter pattern, exactly as the
  // PoC does via the label coder -> InterpretImageProperties -> GlobExpression.
  // Using the direct call keeps the recorded PoC a valid seed while this TU
  // also opens the GetConfigureInfoList route above.
  {
    (void) GlobExpression("anchor-expression", pattern, MagickFalse);
    (void) GlobExpression("anchor-expression", pattern, MagickTrue);
  }

  exception = DestroyExceptionInfo(exception);
  MagickCoreTerminus();
  free(pattern);
  return 0;
}