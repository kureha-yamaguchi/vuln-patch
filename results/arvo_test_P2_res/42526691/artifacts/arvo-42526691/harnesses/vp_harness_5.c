#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include "jq.h"

/* Drive number comparison into decUnitCompare via the RUNTIME path:
 * jq_start/jq_next executing a comparison builtin over JSON input,
 * reaching order_cmp -> jv_cmp -> jvp_number_cmp -> decNumberCompare,
 * a different route than compile-time constant_fold. */
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  /* NUL-terminate the fuzzed bytes, same bytes-to-API mapping as the
   * reference harness so the recorded PoC remains a valid seed. */
  char *prog = (char *)malloc(size + 1);
  if (!prog) return 0;
  memcpy(prog, data, size);
  prog[size] = '\0';

  jq_state *jq = jq_init();
  if (jq == NULL) {
    free(prog);
    return 0;
  }

  /* First route: compile the fuzzed text directly (anchors the PoC,
   * drives constant_fold on literal comparisons at parse time). */
  if (jq_compile(jq, prog)) {
    /* If it compiled, actually execute it so runtime comparison
     * builtins (order_cmp -> jv_cmp -> jvp_number_cmp) run too. */
    jv input = jv_null();
    jq_start(jq, input, 0);
    jv result;
    int guard = 0;
    while (jv_is_valid(result = jq_next(jq))) {
      jv_free(result);
      if (++guard > 1024) break;
    }
    jv_free(result);
  }

  jq_teardown(&jq);

  /* Second route: wrap the fuzzed text as a comparison over numeric
   * input, forcing a RUNTIME number comparison (operands non-const,
   * so constant_fold is skipped and the compare happens in execute).
   * This feeds number literals derived from the fuzzed bytes through
   * the comparison builtins into decNumberCompare / decUnitCompare. */
  jq_state *jq2 = jq_init();
  if (jq2 != NULL) {
    /* Program: compare the input against itself and a fuzzed literal.
     * ". < .  , . > ." runs jv_cmp over whatever JSON we parse. */
    static const char *cmpprog = ". as $x | ($x < $x), ($x > $x), ($x == $x)";
    if (jq_compile(jq2, cmpprog)) {
      /* Parse the fuzzed bytes as JSON; if they form a number literal
       * (like the PoC's digit/exponent strings) this yields a
       * JVP_FLAGS_NUMBER_LITERAL number, taking the decNumber path. */
      jv input = jv_parse(prog);
      if (jv_is_valid(input)) {
        jq_start(jq2, input, 0);
        jv result;
        int guard = 0;
        while (jv_is_valid(result = jq_next(jq2))) {
          jv_free(result);
          if (++guard > 1024) break;
        }
        jv_free(result);
      } else {
        jv_free(input);
      }
    }
    jq_teardown(&jq2);
  }

  free(prog);
  return 0;
}