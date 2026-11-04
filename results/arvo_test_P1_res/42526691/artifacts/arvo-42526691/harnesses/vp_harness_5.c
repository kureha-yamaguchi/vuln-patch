#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include "jq.h"

/* Build a NUL-terminated string from a byte range. */
static char *dupz(const uint8_t *p, size_t n) {
  char *s = (char *)malloc(n + 1);
  if (!s) return NULL;
  if (n) memcpy(s, p, n);
  s[n] = '\0';
  return s;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  /*
   * Anchor: the recorded PoC is a jq *program* string (e.g. "5E...+9E-600...").
   * Keep the reference harness's bytes->API mapping: the whole input is the
   * program text passed, NUL-terminated, to the compiler.  This drives the
   * compile-time constant_fold -> jv_cmp -> decNumberCompare -> decUnitCompare
   * route exactly as the original PoC did.
   *
   * New route: after compiling, actually *run* the program via jq_start/jq_next
   * against a JSON input that is itself derived from the fuzzed bytes.  The
   * runtime comparison builtins (sort / min_by / max_by / order comparisons)
   * reach jvp_number_cmp -> decNumberCompare via order_cmp / sort_cmp /
   * minmax_by -- call paths into the decUnitCompare region that the
   * compile-only harness never exercises.
   */

  if (size == 0) return 0;

  char *program = dupz(data, size);
  if (!program) return 0;

  jq_state *jq = jq_init();
  if (jq == NULL) {
    free(program);
    return 0;
  }

  if (jq_compile(jq, program)) {
    /* Compilation succeeded: drive the compiled program at runtime.
     * Construct a JSON input array whose elements are literal numbers taken
     * from the fuzzed bytes so that runtime number comparisons (sort, etc.)
     * are fed decNumber literals under fuzzer control. */
    jv input = jv_array();

    /* Try to parse the raw input bytes as JSON; if valid, feed that too so a
     * program like "sort" or "min" compares the parsed literal numbers. */
    jv parsed = jv_parse(program);
    if (jv_is_valid(parsed)) {
      input = jv_array_append(input, jv_copy(parsed));
    }
    jv_free(parsed);

    /* Always include a couple of numeric elements built from the raw bytes,
     * so array/number comparison builtins have decNumber operands to crunch. */
    {
      size_t half = size / 2;
      char *a = dupz(data, half);
      char *b = dupz(data + half, size - half);
      if (a) {
        jv na = jv_parse(a);
        if (jv_is_valid(na)) input = jv_array_append(input, na);
        else jv_free(na);
        free(a);
      }
      if (b) {
        jv nb = jv_parse(b);
        if (jv_is_valid(nb)) input = jv_array_append(input, nb);
        else jv_free(nb);
        free(b);
      }
    }

    /* Fallback numeric elements to guarantee comparison work happens. */
    input = jv_array_append(input, jv_number(1));
    input = jv_array_append(input, jv_number(-1));

    jq_start(jq, input, 0);
    for (;;) {
      jv result = jq_next(jq);
      if (!jv_is_valid(result)) {
        jv_free(result);
        break;
      }
      jv_free(result);
    }
  }

  jq_teardown(&jq);
  free(program);
  return 0;
}