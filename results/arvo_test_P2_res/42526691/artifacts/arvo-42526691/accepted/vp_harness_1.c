#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include "jq.h"

/*
 * Anchor: drive the fuzzed bytes straight into jq_compile(), exactly as the
 * reference harness does (NUL-terminated copy, no re-encoding).  That is the
 * path the recorded PoC "5E480463400+9E-600000099" walks: lexer -> yyparse ->
 * gen_binop -> constant_fold -> jv_cmp -> jvp_number_cmp -> decNumberCompare ->
 * decCompareOp -> decCompare -> decUnitCompare, using the thread-local
 * decContext built by tsd_dec_ctx_get() (the patched function).
 *
 * Explore: the constant-folding comparison path is reached whenever two
 * numeric literals are combined with a relational/arithmetic operator.  The
 * exact operator and the surrounding program text influence which branch of
 * decCompareOp/decCompare is taken (sign swap, exponent swap, aligned vs
 * unaligned decUnitCompare).  To widen the routes into the touched region
 * beyond the single PoC operator, we feed the SAME fuzzed body into several
 * comparison/arithmetic operators, so mutation of one seed probes multiple
 * operator branches that all share the decUnitCompare root cause.
 *
 * We do NOT hard-code the PoC; the body is carved from (data,size).
 */

static void try_compile(const char *program) {
  jq_state *jq = jq_init();
  if (jq != NULL) {
    jq_compile(jq, program);
  }
  jq_teardown(&jq);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size == 0)
    return 0;

  /* Primary route: feed the raw fuzzed bytes verbatim (same mapping as the
   * reference harness, so the recorded PoC remains a valid seed). */
  char *null_terminated = (char *)malloc(size + 1);
  if (!null_terminated)
    return 0;
  memcpy(null_terminated, data, size);
  null_terminated[size] = '\0';
  try_compile(null_terminated);
  free(null_terminated);

  /* Secondary routes: wrap the fuzzed body in additional binary comparison /
   * arithmetic expressions.  Each operator exercises a different branch of
   * decCompareOp / decCompare / decUnitCompare (sign, exponent swap, aligned
   * vs unaligned subtract), all of which rely on the patched decContext
   * digit count.  constant_fold only fires when both operands are numeric
   * literals, so most benefit comes from inputs shaped like "<num><op><num>". */
  static const char *const ops[] = {
    ">", "<", ">=", "<=", "==", "!=", "+", "-", "*"
  };
  size_t nops = sizeof(ops) / sizeof(ops[0]);

  for (size_t i = 0; i < nops; i++) {
    const char *op = ops[i];
    size_t olen = strlen(op);
    /* program = "<body> <op> <body>" : both sides are the fuzzed bytes, so a
     * numeric literal body yields two numeric constant operands and reaches
     * constant_fold's jv_cmp path. */
    size_t total = size + olen + size + 1;
    char *expr = (char *)malloc(total);
    if (!expr)
      continue;
    size_t off = 0;
    memcpy(expr + off, data, size); off += size;
    memcpy(expr + off, op, olen);   off += olen;
    memcpy(expr + off, data, size); off += size;
    expr[off] = '\0';
    try_compile(expr);
    free(expr);
  }

  return 0;
}