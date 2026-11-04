#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include "jq.h"

/* Build a comparison expression wrapping two big/extreme number literals
   drawn from the fuzz bytes, so the SAME bytes flow into the decNumber
   comparison region (jvp_number_cmp -> decNumberCompare -> decCompareOp
   -> decCompare -> decUnitCompare) both at compile-time constant folding
   and at run-time evaluation. */

static void run_program(const char *prog) {
  jq_state *jq = jq_init();
  if (!jq) return;

  /* Route A: compile via jq_compile_args (public entry not used by the
     accepted harnesses), which reaches load_program -> jq_parse ->
     yyparse -> gen_binop -> constant_fold -> jv_cmp. */
  if (jq_compile_args(jq, prog, jv_object())) {
    /* Route B: actually execute, driving comparisons through jv_cmp /
       jvp_number_cmp at run time (order_cmp, sort paths, etc). */
    jq_start(jq, jv_null(), 0);
    jv result;
    int guard = 0;
    while (jv_is_valid(result = jq_next(jq))) {
      jv_free(result);
      if (++guard > 64) break;
    }
    jv_free(result);
  }

  jq_teardown(&jq);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size == 0) return 0;

  /* Primary anchored mapping: treat the whole input as a jq program and
     compile it, exactly like the reference harness does, so the recorded
     PoC still reaches the crash site. */
  char *prog = (char *)malloc(size + 1);
  if (!prog) return 0;
  memcpy(prog, data, size);
  prog[size] = '\0';

  run_program(prog);

  free(prog);

  /* Secondary route: synthesize an explicit numeric-comparison program
     from the fuzzed bytes.  Split the payload into two operand strings
     around the first byte interpreted as a comparison-operator selector,
     then feed each comparison operator so order_cmp / jvp_number_cmp /
     decNumberCompare get exercised with mutated extreme literals. */
  if (size >= 3) {
    /* Carve two operand substrings from the payload. */
    size_t mid = (size_t)(data[0]) % size;
    if (mid == 0) mid = 1;
    if (mid >= size) mid = size - 1;

    size_t lhs_len = mid;
    size_t rhs_len = size - mid;

    /* Filter to characters that are valid inside a jq number literal so
       the lexer actually produces two JV_KIND_NUMBER constants (digits,
       sign, exponent marker, decimal point). */
    char *lhs = (char *)malloc(lhs_len + 2);
    char *rhs = (char *)malloc(rhs_len + 2);
    if (lhs && rhs) {
      size_t li = 0, ri = 0;
      for (size_t i = 0; i < lhs_len; i++) {
        unsigned char c = data[i];
        if ((c >= '0' && c <= '9') || c == '.' || c == '-' ||
            c == '+' || c == 'e' || c == 'E') {
          lhs[li++] = (char)c;
        }
      }
      for (size_t i = mid; i < size; i++) {
        unsigned char c = data[i];
        if ((c >= '0' && c <= '9') || c == '.' || c == '-' ||
            c == '+' || c == 'e' || c == 'E') {
          rhs[ri++] = (char)c;
        }
      }
      /* Ensure each side is a syntactically valid number literal. */
      if (li == 0 || !((lhs[0] >= '0' && lhs[0] <= '9') || lhs[0] == '-')) {
        li = 0; lhs[li++] = '1';
      }
      if (ri == 0 || !((rhs[0] >= '0' && rhs[0] <= '9') || rhs[0] == '-')) {
        ri = 0; rhs[ri++] = '1';
      }
      lhs[li] = '\0';
      rhs[ri] = '\0';

      static const char *ops[] = { "<", ">", "==", "!=", "<=", ">=" };
      size_t nops = sizeof(ops) / sizeof(ops[0]);
      size_t opi = (size_t)(data[size - 1]) % nops;
      const char *op = ops[opi];

      /* Program: ( LHS OP RHS ) -- drives constant_fold -> jv_cmp. */
      size_t plen = li + ri + 16;
      char *cmpprog = (char *)malloc(plen);
      if (cmpprog) {
        snprintf(cmpprog, plen, "%s %s %s", lhs, op, rhs);
        run_program(cmpprog);

        /* Metamorphic oracle: antisymmetry of comparison.
           (a < b) and (b > a) must evaluate to the same truth value for
           any correct implementation.  Build both and compare outputs. */
        size_t p2 = li + ri + 16;
        char *fwd = (char *)malloc(p2);
        char *rev = (char *)malloc(p2);
        if (fwd && rev) {
          snprintf(fwd, p2, "%s < %s", lhs, rhs);
          snprintf(rev, p2, "%s > %s", rhs, lhs);

          int got_fwd = 0, val_fwd = -1;
          int got_rev = 0, val_rev = -1;

          jq_state *jqf = jq_init();
          if (jqf && jq_compile(jqf, fwd)) {
            jq_start(jqf, jv_null(), 0);
            jv r = jq_next(jqf);
            if (jv_is_valid(r)) {
              jv_kind k = jv_get_kind(r);
              if (k == JV_KIND_TRUE)  { got_fwd = 1; val_fwd = 1; }
              if (k == JV_KIND_FALSE) { got_fwd = 1; val_fwd = 0; }
            }
            jv_free(r);
          }
          jq_teardown(&jqf);

          jq_state *jqr = jq_init();
          if (jqr && jq_compile(jqr, rev)) {
            jq_start(jqr, jv_null(), 0);
            jv r = jq_next(jqr);
            if (jv_is_valid(r)) {
              jv_kind k = jv_get_kind(r);
              if (k == JV_KIND_TRUE)  { got_rev = 1; val_rev = 1; }
              if (k == JV_KIND_FALSE) { got_rev = 1; val_rev = 0; }
            }
            jv_free(r);
          }
          jq_teardown(&jqr);

          if (got_fwd && got_rev && val_fwd != val_rev) {
            fprintf(stderr,
                    "[oracle:cmp-antisym] (%s < %s)=%d disagrees with "
                    "(%s > %s)=%d\n",
                    lhs, rhs, val_fwd, rhs, lhs, val_rev);
            abort();
          }
        }
        free(fwd);
        free(rev);
        free(cmpprog);
      }
    }
    free(lhs);
    free(rhs);
  }

  return 0;
}