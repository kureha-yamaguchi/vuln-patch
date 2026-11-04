#include <cstdint>

#include <Magick++/Blob.h>
#include <Magick++/Image.h>

#include "utils.cc"
#include "encoder_utils.cc"

// Reach GlobExpression (crash site) through a sibling route that no accepted
// harness walks: GetConfigureInfoList -> GlobExpression -> __tolower_l.
// This is the same root cause (unchecked UTF/glob pattern handling feeding
// __tolower_l), reached via the configure-list public API rather than the
// label coder / InterpretImageProperties path.

#include <MagickCore/MagickCore.h>

using namespace MagickCore;

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // The reference PoC bytes are a glob-ish pattern (e.g. "%[#]%[*...]").
  // Keep the bytes-to-string mapping identical to the reference harness:
  // construct a NUL-terminated pattern string directly from (data, size).
  if (size > MagickPathExtent)
    return 0;

  char *pattern = (char *) malloc(size + 1);
  if (pattern == (char *) NULL)
    return 0;
  if (size > 0)
    memcpy(pattern, data, size);
  pattern[size] = '\0';

  ExceptionInfo *exception = AcquireExceptionInfo();

  // ---- NEW ROUTE 1: GetConfigureInfoList ----
  // This public API matches the fuzzed pattern against configure entries using
  // GlobExpression, reaching the crash site along an entirely different call
  // chain than the label coder path.
  {
    size_t number_options = 0;
    const ConfigureInfo **configure_list =
      GetConfigureInfoList(pattern, &number_options, exception);
    if (configure_list != (const ConfigureInfo **) NULL)
      configure_list = (const ConfigureInfo **)
        RelinquishMagickMemory((void *) configure_list);
  }

  // ---- NEW ROUTE 2: InvokeDelegate path via a crafted delegate pattern ----
  // (left out: requires a valid delegate; keep route surface focused.)

  // ---- Oracle: GlobExpression idempotence / self-match relation ----
  // Any correct glob matcher: a pattern with no wildcard/class metacharacters
  // must match itself case-insensitively exactly when it matches
  // case-sensitively.  We only check this for "plain" patterns (no glob
  // metacharacters), where self-match must be MagickTrue for any correct
  // implementation.
  {
    bool plain = (size > 0);
    for (size_t i = 0; i < size; i++) {
      unsigned char c = (unsigned char) pattern[i];
      if (c == '*' || c == '[' || c == ']' || c == '?' || c == '\\' ||
          c == '{' || c == '}' || c >= 0x80) {
        plain = false;
        break;
      }
    }
    if (plain) {
      MagickBooleanType cs =
        GlobExpression(pattern, pattern, MagickFalse);
      MagickBooleanType ci =
        GlobExpression(pattern, pattern, MagickTrue);
      // A plain pattern must match itself under both case modes.
      if (cs != MagickTrue) {
        fprintf(stderr,
          "[oracle:glob-selfmatch-cs] plain pattern failed to match itself "
          "case-sensitively\n");
        std::abort();
      }
      if (ci != MagickTrue) {
        fprintf(stderr,
          "[oracle:glob-selfmatch-ci] plain pattern failed to match itself "
          "case-insensitively\n");
        std::abort();
      }
    }
  }

  // ---- Anchor: drive the raw fuzzed pattern straight through GlobExpression,
  // which is the crash frame.  Reached here only on a fixed build (routes above
  // run first).  Use a distinct expression so the case-insensitive path
  // exercises __tolower_l. ----
  (void) GlobExpression("anchor-expression", pattern, MagickTrue);
  (void) GlobExpression(pattern, pattern, MagickFalse);

  exception = DestroyExceptionInfo(exception);
  free(pattern);
  return 0;
}

#include "travis.cc"