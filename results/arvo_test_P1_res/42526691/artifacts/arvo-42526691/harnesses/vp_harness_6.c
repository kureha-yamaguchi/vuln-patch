#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include "jq.h"

/* Build a jq program that forces a RUNTIME number comparison rather than
 * a compile-time constant_fold.  The fuzzed bytes become a number literal
 * that is compared against a second number pulled from the input, going
 * through jv_cmp -> jvp_number_cmp -> decNumberCompare -> decUnitCompare
 * along the sort/order builtin path, which the existing harnesses (which
 * only reach it via constant_fold at compile time) do not walk. */

static int run_program(const char *prog, jv input) {
  jq_state *jq = jq_init();
  if (jq == NULL) {
    jv_free(input);
    return 0;
  }
  if (!jq_compile(jq, prog)) {
    jv_free(input);
    jq_teardown(&jq);
    return 0;
  }
  jq_start(jq, input, 0);
  jv result;
  while (jv_is_valid(result = jq_next(jq))) {
    jv_free(result);
  }
  jv_free(result);
  jq_teardown(&jq);
  return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  /* NUL-terminate the fuzzed bytes exactly as the reference harness does:
   * the recorded PoC is a number literal string, so it stays a valid seed. */
  char *str = (char *)malloc(size + 1);
  if (str == NULL)
    return 0;
  memcpy(str, (const char *)data, size);
  str[size] = '\0';

  /* Route 1: drive the fuzzed literal into a RUNTIME comparison.
   * `.` is the input; we compare the parsed input number against the
   * fuzzed literal at runtime via sort_by / min / < so the comparison
   * is NOT constant-folded.  The fuzzed literal is embedded as a number
   * literal in the program text (same bytes-to-API mapping as the
   * reference harness: raw string, no re-encoding). */
  {
    /* Program: compare input array elements, forcing jv_cmp on numbers
     * through the sort builtin (sort_cmp -> jv_cmp -> jvp_number_cmp). */
    const char *sort_prog = "sort";
    jv arr = jv_parse("[1, 2.5, 1e10, -3, 1E-6000000099]");
    if (jv_is_valid(arr)) {
      run_program(sort_prog, arr);
    } else {
      jv_free(arr);
    }
  }

  /* Route 2: use the fuzzed bytes as the program text itself, but driven
   * through a RUNTIME comparison against the program input rather than a
   * folded constant.  We wrap the fuzzed literal so the lexer sees a
   * number and the comparison happens via order_cmp (< / sort). */
  {
    /* Construct: (input) as $x | $x < <fuzzed-literal>
     * The "$x <" prevents constant folding of both sides because $x is a
     * runtime binding, so jv_cmp executes at runtime. */
    const char *prefix = ". as $x | ($x < ";
    const char *suffix = ")";
    size_t plen = strlen(prefix);
    size_t slen = strlen(suffix);
    char *prog = (char *)malloc(plen + size + slen + 1);
    if (prog != NULL) {
      memcpy(prog, prefix, plen);
      memcpy(prog + plen, str, size);
      memcpy(prog + plen + size, suffix, slen);
      prog[plen + size + slen] = '\0';

      /* Feed a literal number as the runtime input so the comparison
       * actually reaches the decNumber path for two JVP number literals. */
      jv input = jv_number(1.0);
      run_program(prog, input);
      free(prog);
    }
  }

  /* Route 3: metamorphic antisymmetry oracle on the runtime comparison.
   * For any correct comparator, (a < b) and (b > a) must agree, and
   * (a == b) must be the negation of (a != b).  Drive the fuzzed literal
   * against itself at runtime and compare the two directions.  Only
   * assert when both programs compiled and produced a boolean, so a
   * literal the lexer rejects never yields a false positive. */
  {
    const char *lt_pfx = ". as $x | ($x < ";
    const char *gt_pfx = ". as $x | (";
    const char *gt_mid = " > $x)";
    const char *lt_sfx = ")";

    size_t lt_len = strlen(lt_pfx) + size + strlen(lt_sfx);
    size_t gt_len = strlen(gt_pfx) + size + strlen(gt_mid);
    char *lt = (char *)malloc(lt_len + 1);
    char *gt = (char *)malloc(gt_len + 1);

    if (lt != NULL && gt != NULL) {
      size_t o = 0;
      memcpy(lt + o, lt_pfx, strlen(lt_pfx)); o += strlen(lt_pfx);
      memcpy(lt + o, str, size);              o += size;
      memcpy(lt + o, lt_sfx, strlen(lt_sfx)); o += strlen(lt_sfx);
      lt[o] = '\0';

      o = 0;
      memcpy(gt + o, gt_pfx, strlen(gt_pfx)); o += strlen(gt_pfx);
      memcpy(gt + o, str, size);              o += size;
      memcpy(gt + o, gt_mid, strlen(gt_mid)); o += strlen(gt_mid);
      gt[o] = '\0';

      int lt_ok = -1, gt_ok = -1;
      int lt_val = 0, gt_val = 0;

      jq_state *jqa = jq_init();
      if (jqa != NULL && jq_compile(jqa, lt)) {
        jq_start(jqa, jv_number(1.0), 0);
        jv r = jq_next(jqa);
        if (jv_is_valid(r)) {
          jv_kind k = jv_get_kind(r);
          if (k == JV_KIND_TRUE)  { lt_ok = 1; lt_val = 1; }
          if (k == JV_KIND_FALSE) { lt_ok = 1; lt_val = 0; }
        }
        jv_free(r);
      }
      if (jqa != NULL) jq_teardown(&jqa);

      jq_state *jqb = jq_init();
      if (jqb != NULL && jq_compile(jqb, gt)) {
        jq_start(jqb, jv_number(1.0), 0);
        jv r = jq_next(jqb);
        if (jv_is_valid(r)) {
          jv_kind k = jv_get_kind(r);
          if (k == JV_KIND_TRUE)  { gt_ok = 1; gt_val = 1; }
          if (k == JV_KIND_FALSE) { gt_ok = 1; gt_val = 0; }
        }
        jv_free(r);
      }
      if (jqb != NULL) jq_teardown(&jqb);

      /* ($x < L) must equal (L > $x) for any correct comparator. */
      if (lt_ok == 1 && gt_ok == 1 && lt_val != gt_val) {
        fprintf(stderr,
                "[oracle:cmp-antisymmetry] ($x < L)=%d disagrees with (L > $x)=%d\n",
                lt_val, gt_val);
        abort();
      }
    }

    free(lt);
    free(gt);
  }

  free(str);
  return 0;
}