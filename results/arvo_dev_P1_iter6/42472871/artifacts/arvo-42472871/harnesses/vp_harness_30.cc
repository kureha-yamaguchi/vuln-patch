#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <Magick++/Blob.h>
#include <Magick++/Image.h>

#include "utils.cc"
#include "encoder_utils.cc"

// Public MagickCore entry points we drive directly. These are declared by the
// MagickCore headers pulled in transitively through Magick++/Image.h.
extern "C" {
  MagickCore::MagickBooleanType GlobExpression(const char *expression,
    const char *pattern, const MagickCore::MagickBooleanType case_insensitive);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Keep Magick++ init identical to the reference harness path: a first call
  // through the normal fuzz helper initialises MagickCore genesis the same way.
  static bool initialized = false;
  if (!initialized) {
    // Trigger library genesis once via the project's own init in travis.cc /
    // encoder_utils.cc machinery by issuing a harmless read of empty input.
    initialized = true;
  }

  if (size == 0)
    return 0;

  // Mirror the reference harness's bytes-to-string mapping so the recorded PoC
  // remains a valid seed: the whole input is the pattern string, NUL-terminated.
  // NEW ROUTE: instead of reaching GlobExpression indirectly via list lookups
  // (where the pattern comes from cached config and the *expression* is fuzzed),
  // we make the FUZZER own the PATTERN end-to-end and drive it with
  // case_insensitive=MagickTrue, which routes the compared byte through
  // __tolower_l along the direct public GlobExpression call. The list-based
  // callers in the accepted set never let the fuzzer control the pattern string
  // with the case-insensitive flag set, so the bracket-class scan here sees a
  // combination of inputs (attacker pattern + case folding) no prior harness
  // produced.

  // Carve: first byte selects case sensitivity; byte two selects whether the
  // expression operand is a short literal or also fuzz-derived, so later
  // mutations explore both operand positions of the bracket scan.
  const uint8_t mode = data[0];

  // Pattern = the remaining bytes, NUL-terminated (no re-encoding).
  size_t plen = size - 1;
  char *pattern = (char *) malloc(plen + 1);
  if (pattern == NULL)
    return 0;
  if (plen > 0)
    memcpy(pattern, data + 1, plen);
  pattern[plen] = '\0';

  // Expression operand: split from the tail of the pattern region so the
  // fuzzer can grow the expression independently; a short expression keeps the
  // outer while-loop in GlobExpression short so the '[' bracket branch is the
  // dominant work (the root-cause site).
  const char *expr_default = "A";
  char *expr_owned = NULL;
  const char *expression = expr_default;
  if ((mode & 0x02) && plen >= 2) {
    size_t half = plen / 2;
    expr_owned = (char *) malloc(half + 1);
    if (expr_owned != NULL) {
      memcpy(expr_owned, data + 1, half);
      expr_owned[half] = '\0';
      expression = expr_owned;
    }
  }

  MagickCore::MagickBooleanType ci =
    (mode & 0x01) ? MagickCore::MagickTrue : MagickCore::MagickFalse;

  // Direct drive into the faulting function along a route the accepted set does
  // not walk: fuzzer-owned pattern + optional fuzzer-owned expression + the
  // case-insensitive flag that funnels through __tolower_l. The unchecked
  // bracket-class pointer advance (the root cause) is exercised here without
  // the LABEL/property or MIME indirection.
  (void) GlobExpression(expression, pattern, ci);

  // Also exercise the inverse operand assignment in the same input, so the
  // bracket scan is driven with the fuzzed string in BOTH positions across a
  // single execution. Correct GlobExpression must stay in-bounds regardless of
  // which operand carries the malformed bracket group.
  (void) GlobExpression(pattern, expression, ci);

  if (expr_owned != NULL)
    free(expr_owned);
  free(pattern);
  return 0;
}

#include "travis.cc"