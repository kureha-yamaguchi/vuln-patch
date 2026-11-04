#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "jq.h"

/* Public entry points used:
 *   jq_init, jq_teardown            (setup, as reference harness)
 *   jq_compile                       (anchored PoC mapping, verbatim bytes->string)
 *   jq_compile_args                  (NEW route: non-default args path into
 *                                     load_program -> jq_parse -> yyparse ->
 *                                     gen_binop -> constant_fold -> jv_cmp ->
 *                                     jvp_number_cmp -> decNumberCompare ->
 *                                     decCompareOp -> decCompare -> decUnitCompare)
 */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  /* ---- Preserve the reference harness byte-to-API mapping exactly. ---- */
  char *null_terminated = (char *)malloc(size + 1);
  if (null_terminated == NULL)
    return 0;
  memcpy(null_terminated, (const char *)data, size);
  null_terminated[size] = '\0';

  /* ---- NEW ROUTE (run BEFORE the anchored call, so it executes fully on a
   *      fixed build): drive the same bytes through jq_compile_args with a
   *      non-default array args object. This is a public entry point not
   *      exercised by the accepted harnesses (which only use jq_compile). ----
   */
  {
    jq_state *jq_args = jq_init();
    if (jq_args != NULL) {
      /* jq_compile_args asserts the kind is ARRAY or OBJECT; use an array. */
      jv args = jv_array();
      jq_compile_args(jq_args, null_terminated, args);
    }
    jq_teardown(&jq_args);
  }

  /* ---- Second NEW shaping: wrap the fuzzed payload as both operands of a
   *      comparison operator so the parser's constant folding is forced to
   *      compare two number literals (the exact jv_cmp -> decUnitCompare
   *      route), even if the raw input alone wouldn't form such an expression.
   *      We embed the payload between an opening and a comparison so mutation
   *      can explore many operand shapes. ----
   */
  {
    /* Build:  (<payload>) == (<payload>)   */
    const char *pre = "(";
    const char *mid = ") == (";
    const char *post = ")";
    size_t need = strlen(pre) + size + strlen(mid) + size + strlen(post) + 1;
    char *prog = (char *)malloc(need);
    if (prog != NULL) {
      size_t off = 0;
      memcpy(prog + off, pre, strlen(pre));           off += strlen(pre);
      memcpy(prog + off, null_terminated, size);      off += size;
      memcpy(prog + off, mid, strlen(mid));           off += strlen(mid);
      memcpy(prog + off, null_terminated, size);      off += size;
      memcpy(prog + off, post, strlen(post));         off += strlen(post);
      prog[off] = '\0';

      jq_state *jq_cmp = jq_init();
      if (jq_cmp != NULL) {
        jq_compile(jq_cmp, prog);
      }
      jq_teardown(&jq_cmp);
      free(prog);
    }
  }

  /* ---- ANCHORED call: feed the PoC bytes to the API exactly as the
   *      reference harness does. This reproduces the original route and keeps
   *      the recorded PoC a valid crashing seed. ----
   */
  {
    jq_state *jq = jq_init();
    if (jq != NULL) {
      jq_compile(jq, null_terminated);
    }
    jq_teardown(&jq);
  }

  free(null_terminated);
  return 0;
}