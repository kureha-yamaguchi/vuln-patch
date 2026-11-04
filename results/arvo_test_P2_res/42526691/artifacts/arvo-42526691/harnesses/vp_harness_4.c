#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include "jq.h"

/*
 * Sibling-route harness for the decUnitCompare SEGV.
 *
 * The accepted harness reaches decUnitCompare via constant_fold at COMPILE
 * time (two literal constants folded by gen_binop -> constant_fold -> jv_cmp).
 *
 * This harness instead reaches the SAME decNumber comparison region at
 * RUN time: it compiles a program that compares a runtime value against a
 * literal, then executes it with jq_start / jq_next. Because one operand is
 * runtime input ("."), the parser cannot constant-fold the comparison, so
 * the decNumberCompare / decCompareOp / decCompare / decUnitCompare chain is
 * driven from order_cmp -> jv_cmp -> jvp_number_cmp at execution time --
 * a route (order_cmp, jq_start, jq_next, jv_parse, jv_copy) that no accepted
 * harness walks.
 *
 * The recorded PoC bytes are still used verbatim as the comparison literal,
 * so the same large-exponent decNumber that crashed the folding path is fed
 * through the runtime path too.
 */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size == 0)
    return 0;

  /* Copy the fuzzed bytes into a NUL-terminated buffer (same mapping as the
     reference harness: raw bytes, no length prefix, no re-encoding). */
  char *lit = (char *)malloc(size + 1);
  if (!lit)
    return 0;
  memcpy(lit, data, size);
  lit[size] = '\0';

  /* Strip embedded NULs so the whole payload participates in the program
     text (the lexer stops at NUL otherwise). */
  for (size_t i = 0; i < size; i++)
    if (lit[i] == '\0')
      lit[i] = ' ';

  /*
   * Build a program that forces a *runtime* number comparison between the
   * fuzzed literal and the runtime input ".".  This cannot be constant
   * folded, so jv_cmp / jvp_number_cmp / decNumberCompare run during
   * jq_next, via order_cmp (the _less builtin).
   *
   * Example program text: ". < (<literal>)"
   */
  const char *prefix = ". < (";
  const char *suffix = ")";
  size_t proglen = strlen(prefix) + size + strlen(suffix);
  char *prog = (char *)malloc(proglen + 1);
  if (!prog) {
    free(lit);
    return 0;
  }
  strcpy(prog, prefix);
  strcat(prog, lit);
  strcat(prog, suffix);

  jq_state *jq = jq_init();
  if (jq != NULL) {
    if (jq_compile(jq, prog)) {
      /* Program compiled: execute it so the comparison happens at runtime.
         Feed a number literal (also derived from the fuzzed bytes) as the
         runtime input so the other operand is a JVP_FLAGS_NUMBER_LITERAL
         decNumber too -- exercising the decNumber vs decNumber path. */
      jv input = jv_number_value(jv_null()) == 0.0 ? jv_null() : jv_null();
      /* Use a decNumber-bearing literal as input as well, re-using the
         fuzzed bytes so mutation drives both operands. */
      jv runtime_input = jv_parse(lit);
      if (!jv_is_valid(runtime_input)) {
        jv_free(runtime_input);
        runtime_input = jv_null();
      }
      jv_free(input);

      jq_start(jq, runtime_input, 0);
      jv result;
      int guard = 0;
      while (jv_is_valid(result = jq_next(jq))) {
        jv_free(result);
        if (++guard > 64)
          break;
      }
      jv_free(result);
    }
  }
  jq_teardown(&jq);

  free(prog);
  free(lit);
  return 0;
}