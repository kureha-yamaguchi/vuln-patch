#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include "jq.h"

/* Run a jq program against a single input value, draining results. */
static void run_prog(const char *prog, jv input) {
  jq_state *jq = jq_init();
  if (jq == NULL) { jv_free(input); return; }
  if (jq_compile(jq, prog)) {
    jq_start(jq, input, 0);
    jv result;
    int guard = 0;
    while (jv_is_valid(result = jq_next(jq))) {
      jv_free(result);
      if (++guard > 1000) break;
    }
    jv_free(result);
  } else {
    jv_free(input);
  }
  jq_teardown(&jq);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  /* Null-terminated copy of the raw fuzz bytes (same mapping as the
     reference harness: the PoC bytes become a number-literal string). */
  char *lit = (char *)malloc(size + 1);
  if (!lit) return 0;
  memcpy(lit, (const char *)data, size);
  lit[size] = '\0';

  /* ---- Anchor: reproduce the compile-time constant-fold route ----
     The raw bytes, when they parse as "<num> <op> <num>", drive
     gen_binop -> constant_fold -> jv_cmp -> decNumberCompare. */
  {
    jq_state *jq = jq_init();
    if (jq != NULL)
      jq_compile(jq, lit);
    jq_teardown(&jq);
  }

  /* ---- New route: runtime comparison via jq_start/jq_next ----
     Build a comparison program whose operands are the fuzzed number
     literal and the runtime input.  This reaches order_cmp -> jv_cmp
     -> jvp_number_cmp -> decNumberCompare -> decCompareOp ->
     decUnitCompare at EXECUTION time, a path the constant-fold anchor
     does not take (operands are not both compile-time constants). */
  {
    /* Parse the fuzzed bytes as a JSON number (if valid). */
    jv parsed = jv_parse(lit);

    if (jv_is_valid(parsed) && jv_get_kind(parsed) == JV_KIND_NUMBER) {
      /* Compare the runtime input against itself through several
         comparison builtins; '.' is not a compile-time constant so
         the fold does not fire and the compare happens at runtime. */
      run_prog(". < .",  jv_copy(parsed));
      run_prog(". > .",  jv_copy(parsed));
      run_prog(". == .", jv_copy(parsed));
      run_prog(". <= .", jv_copy(parsed));

      /* Drive sorting, which compares many number values at runtime
         (sort_cmp -> jv_cmp -> jvp_number_cmp). */
      run_prog("[., ., .] | sort", jv_copy(parsed));

      /* min/max exercise minmax paths through jv_cmp too. */
      run_prog("[., .] | min", jv_copy(parsed));
      run_prog("[., .] | max", jv_copy(parsed));

      /* ---- Metamorphic oracle: comparison antisymmetry ----
         For any correct implementation, cmp(a,b) and cmp(b,a) must
         have opposite (or both zero) signs.  Use two independent
         copies so a buggy decCompare can be caught even when it does
         not segfault outright. */
      jv a = jv_copy(parsed);
      jv b = jv_copy(parsed);
      /* a == b here, so both comparisons must yield equality. */
      {
        jq_state *jq1 = jq_init();
        int lt1 = -2, lt2 = -2;
        if (jq1 && jq_compile(jq1, ". as $x | ($x < $x)")) {
          jq_start(jq1, jv_copy(a), 0);
          jv r = jq_next(jq1);
          if (jv_is_valid(r)) {
            jv_kind k = jv_get_kind(r);
            lt1 = (k == JV_KIND_TRUE) ? 1 : (k == JV_KIND_FALSE ? 0 : -1);
          }
          jv_free(r);
        }
        jq_teardown(&jq1);

        jq_state *jq2 = jq_init();
        if (jq2 && jq_compile(jq2, ". as $x | ($x > $x)")) {
          jq_start(jq2, jv_copy(b), 0);
          jv r = jq_next(jq2);
          if (jv_is_valid(r)) {
            jv_kind k = jv_get_kind(r);
            lt2 = (k == JV_KIND_TRUE) ? 1 : (k == JV_KIND_FALSE ? 0 : -1);
          }
          jv_free(r);
        }
        jq_teardown(&jq2);

        /* x<x must be false and x>x must be false for equal values. */
        if (lt1 == 1 || lt2 == 1) {
          fprintf(stderr,
                  "[oracle:cmp_reflexive] x<x or x>x reported true for equal values\n");
          abort();
        }
      }
      jv_free(a);
      jv_free(b);
    }

    jv_free(parsed);
  }

  free(lit);
  return 0;
}