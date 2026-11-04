#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include "jq.h"
#include "jv.h"

/* Route into the decNumber comparison region at RUNTIME, not just at
 * compile-time constant folding.  The reference harness only reaches
 * decUnitCompare through constant_fold during jq_compile.  Here we also
 * run the compiled program against fuzzed JSON input with jq_start/jq_next,
 * so comparison builtins (_less, _equal, sort, min, max, unique ...) invoke
 * jvp_number_cmp -> decNumberCompare -> decCompareOp -> decUnitCompare on
 * number literals carried through the runtime, a different entry path into
 * the same crash region. */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  /* Carve: first byte selects an input-JSON flavour, the rest is the
   * program text (same bytes-to-string mapping as the reference harness,
   * so the recorded PoC still lands in jq_compile unchanged). */
  if (size == 0)
    return 0;

  uint8_t sel = data[0];
  const uint8_t *prog_bytes = data + 1;
  size_t prog_len = size - 1;

  /* Null-terminated program string (reference-harness mapping). */
  char *program = (char *)malloc(prog_len + 1);
  if (!program)
    return 0;
  if (prog_len)
    memcpy(program, prog_bytes, prog_len);
  program[prog_len] = '\0';

  jq_state *jq = jq_init();
  if (jq == NULL) {
    free(program);
    return 0;
  }

  int compiled = jq_compile(jq, program);
  free(program);

  if (compiled) {
    /* Build a runtime input so the program body actually executes and
     * drives number comparisons through jvp_number_cmp at runtime. */
    jv input = jv_invalid();
    switch (sel & 0x7) {
      case 0:
        /* Array of number literals to compare/sort. */
        input = jv_parse("[5E480463400, 9E-60000000, -1, 2, 2, 0.0, 1E9]");
        break;
      case 1:
        input = jv_parse("{\"a\": 5E480463400, \"b\": 9E-6000000, \"c\": 0}");
        break;
      case 2:
        input = jv_parse("[[1,2],[1,3],[1,2]]");
        break;
      case 3:
        input = jv_number(5E300);
        break;
      case 4:
        input = jv_parse("[9E-60000000, 5E480463400]");
        break;
      case 5:
        input = jv_null();
        break;
      case 6:
        input = jv_parse("[\"5E480463400\", \"9E-6000000\"]");
        break;
      default:
        input = jv_parse("1E99999999");
        break;
    }

    if (jv_get_kind(input) == JV_KIND_INVALID) {
      jv_free(input);
      input = jv_null();
    }

    /* jq_start takes ownership of input; iterate all results. */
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
  return 0;
}