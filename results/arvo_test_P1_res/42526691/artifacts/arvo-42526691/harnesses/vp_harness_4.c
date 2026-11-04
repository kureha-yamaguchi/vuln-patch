#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include "jq.h"

/* Drive decimal-literal comparison through the RUNTIME execution path
 * (jv_cmp -> jvp_number_cmp -> decNumberCompare -> decCompare -> decUnitCompare)
 * reached via sort/min/max/comparison builtins at runtime, a different route
 * than the compile-time constant_fold path that the recorded PoC took. */

static void run_program(const char *prog, jv input) {
  jq_state *jq = jq_init();
  if (jq == NULL) {
    jv_free(input);
    return;
  }
  if (jq_compile(jq, prog)) {
    /* Feed the parsed decimal value into the program so runtime comparison
     * builtins exercise jv_cmp on it. */
    jq_start(jq, input, 0);
    int guard = 0;
    for (;;) {
      jv result = jq_next(jq);
      if (!jv_is_valid(result)) {
        jv_free(result);
        break;
      }
      jv_free(result);
      if (++guard > 4096) break;
    }
  } else {
    jv_free(input);
  }
  jq_teardown(&jq);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  /* Same bytes->string mapping as the reference harness. */
  char *null_terminated = (char *)malloc(size + 1);
  if (null_terminated == NULL)
    return 0;
  memcpy(null_terminated, (const char *)data, size);
  null_terminated[size] = '\0';

  /* ANCHOR: original compile-time route. The recorded PoC reproduces the
   * known crash here via constant_fold during parsing. On a fixed build this
   * returns and the rest of the harness runs. */
  {
    jq_state *jq = jq_init();
    if (jq != NULL) {
      jq_compile(jq, null_terminated);
    }
    jq_teardown(&jq);
  }

  /* NEW ROUTE 1: parse the fuzzed bytes as a JSON number/value and push it
   * through runtime comparison builtins.  These call jv_cmp on the parsed
   * decimal literal, reaching decUnitCompare via order_cmp / sort_cmp /
   * minmax_by rather than constant_fold. */
  {
    jv parsed = jv_parse(null_terminated);
    if (jv_is_valid(parsed)) {
      /* Build an array holding the value twice plus a tiny literal so that
       * sort/unique/min/max must compare the pathological decimal number. */
      jv arr = jv_array();
      arr = jv_array_append(arr, jv_copy(parsed));
      arr = jv_array_append(arr, jv_number(0));
      arr = jv_array_append(arr, parsed);

      /* sort -> sort_cmp -> jv_cmp -> jvp_number_cmp -> decNumberCompare */
      run_program("sort", jv_copy(arr));
      /* unique -> sort_cmp path */
      run_program("unique", jv_copy(arr));
      /* min / max -> order_cmp / minmax_by */
      run_program("min", jv_copy(arr));
      run_program("max", jv_copy(arr));
      /* explicit comparison operators at runtime (not folded) */
      run_program(".[0] < .[2]", jv_copy(arr));
      run_program(".[0] == .[2]", jv_copy(arr));
      run_program(".[0] >= .[1]", jv_copy(arr));
      jv_free(arr);
    } else {
      jv_free(parsed);
    }
  }

  /* NEW ROUTE 2: use the parsed value as a program argument so that a
   * comparison between a literal in the program and the arg value runs at
   * runtime through jv_cmp as well. */
  {
    jv parsed = jv_parse(null_terminated);
    if (jv_is_valid(parsed)) {
      jq_state *jq = jq_init();
      if (jq != NULL) {
        jv named = jv_object();
        named = jv_object_set(named, jv_string("x"), parsed);
        /* jq_compile_args binds $x; program compares input with $x at runtime */
        if (jq_compile_args(jq, "($x) as $v | (. < $v), (. == $v), ([., $v] | sort)", jv_copy(named))) {
          jq_start(jq, jv_number(0), 0);
          int guard = 0;
          for (;;) {
            jv result = jq_next(jq);
            if (!jv_is_valid(result)) { jv_free(result); break; }
            jv_free(result);
            if (++guard > 4096) break;
          }
        }
        jv_free(named);
      }
      jq_teardown(&jq);
    } else {
      jv_free(parsed);
    }
  }

  free(null_terminated);
  return 0;
}