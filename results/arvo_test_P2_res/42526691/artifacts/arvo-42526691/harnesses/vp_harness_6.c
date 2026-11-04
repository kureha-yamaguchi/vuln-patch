#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include "jq.h"
#include "jv.h"

/* Route into the number-comparison region (decUnitCompare) through the
 * public jv_parse + jv_cmp APIs, bypassing the jq_compile/constant_fold path
 * that the accepted harness used. The PoC "5E480463400+9E-600000099" is a jq
 * program; when fed to jv_parse it parses as a leading JSON number literal,
 * and splitting the input on the operator gives two number literals whose
 * comparison exercises the same decNumber comparison code the fix touched. */

static jv parse_num_token(const char *s, size_t n) {
  /* copy and NUL-terminate; jv_parse wants a C string */
  char *buf = (char *)malloc(n + 1);
  if (!buf) return jv_invalid();
  memcpy(buf, s, n);
  buf[n] = '\0';
  jv v = jv_parse(buf);
  free(buf);
  return v;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size == 0) return 0;

  /* Build a NUL-terminated copy of the whole input. */
  char *null_terminated = (char *)malloc(size + 1);
  if (!null_terminated) return 0;
  memcpy(null_terminated, data, size);
  null_terminated[size] = '\0';

  /* Find a split point: first byte that is not part of a JSON number so we can
   * carve two number-literal substrings and compare them directly. This mimics
   * how the PoC "<num><op><num>" is shaped, but routes through jv_parse/jv_cmp
   * instead of the parser's constant_fold. */
  size_t split = 0;
  while (split < size) {
    char c = null_terminated[split];
    int is_numish = (c >= '0' && c <= '9') || c == '+' || c == '-' ||
                    c == '.' || c == 'e' || c == 'E';
    /* allow leading sign only at position 0 */
    if (split != 0 && (c == '+' || c == '-')) {
      /* a sign in the middle likely starts the second operand; stop here */
      break;
    }
    if (!is_numish) break;
    split++;
  }

  /* Left operand: [0, split). Right operand: skip one separator byte then rest. */
  jv left = jv_invalid();
  jv right = jv_invalid();

  if (split > 0) {
    left = parse_num_token(null_terminated, split);
  }

  size_t rstart = split;
  if (rstart < size) {
    /* skip a single operator/separator character */
    rstart++;
  }
  if (rstart < size) {
    right = parse_num_token(null_terminated + rstart, size - rstart);
  }

  /* Only compare when both parsed to numbers; this reaches jvp_number_cmp ->
   * decNumberCompare -> decCompareOp -> decCompare -> decUnitCompare. */
  if (jv_is_valid(left) && jv_is_valid(right) &&
      jv_get_kind(left) == JV_KIND_NUMBER &&
      jv_get_kind(right) == JV_KIND_NUMBER) {

    int c_lr = jv_cmp(jv_copy(left), jv_copy(right));
    int c_rl = jv_cmp(jv_copy(right), jv_copy(left));

    /* Metamorphic oracle: comparison must be antisymmetric. Any correct cmp
     * implementation satisfies sign(cmp(a,b)) == -sign(cmp(b,a)). A fix that
     * only suppressed the crash but left the comparison lopsided would show up
     * here. */
    int s1 = (c_lr > 0) - (c_lr < 0);
    int s2 = (c_rl > 0) - (c_rl < 0);
    if (s1 != -s2) {
      fprintf(stderr,
              "[oracle:cmp_antisymmetry] cmp(a,b)=%d cmp(b,a)=%d\n",
              c_lr, c_rl);
      abort();
    }

    /* Reflexivity: a compared with itself must be 0. */
    int c_self = jv_cmp(jv_copy(left), jv_copy(left));
    if (c_self != 0) {
      fprintf(stderr, "[oracle:cmp_reflexivity] cmp(a,a)=%d\n", c_self);
      abort();
    }
  }

  jv_free(left);
  jv_free(right);

  /* Also drive the full input through jv_parse once as a whole; this exercises
   * number-literal construction for arbitrary extreme exponents. */
  jv whole = jv_parse(null_terminated);
  jv_free(whole);

  free(null_terminated);
  return 0;
}