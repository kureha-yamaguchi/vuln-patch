#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include "jq.h"

/* Programs that drive runtime jv_cmp over parsed number literals through
   routes other than constant_fold: sort_cmp, order_cmp, minmax_by. */
static const char *progs[] = {
  "sort",
  "min",
  "max",
  "unique",
  "sort_by(.)",
  "min_by(.)",
  "max_by(.)",
  "group_by(.)",
  ". as $x | $x[0] < $x[1]",
  "add"
};
#define NPROGS (int)(sizeof(progs)/sizeof(progs[0]))

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size < 2)
    return 0;

  int sel = data[0] % NPROGS;
  const char *prog = progs[sel];

  /* Remainder is the JSON document fed as program input.
     We wrap/trust the fuzzer to produce arrays of number literals so that
     runtime comparison over JVP_FLAGS_NUMBER_LITERAL values is exercised. */
  size_t plen = size - 1;
  char *input_text = (char *)malloc(plen + 1);
  if (!input_text)
    return 0;
  memcpy(input_text, data + 1, plen);
  input_text[plen] = '\0';

  jq_state *jq = jq_init();
  if (jq == NULL) {
    free(input_text);
    return 0;
  }

  if (jq_compile(jq, prog)) {
    /* Parse the fuzzed input as JSON. jv_parse yields number literals that
       carry the decNumber representation, so comparing them at runtime drives
       decNumberCompare -> decUnitCompare along the sort/min/max route. */
    jv parsed = jv_parse(input_text);
    if (jv_is_valid(parsed)) {
      /* Drive the program over the parsed input; this executes the
         comparison builtins (sort_cmp / order_cmp / minmax_by) that call
         jv_cmp -> jvp_number_cmp -> decNumberCompare -> decUnitCompare. */
      jq_start(jq, parsed, 0);
      jv result;
      int guard = 0;
      while (jv_is_valid(result = jq_next(jq))) {
        jv_free(result);
        if (++guard > 100000)
          break;
      }
      jv_free(result);
    } else {
      jv_free(parsed);

      /* Fallback: if the fuzzed bytes weren't valid JSON, still exercise the
         constant-fold-independent runtime path by feeding an array built from
         two numeric literals derived from the raw bytes. */
      char fallback[128];
      long a = 0, b = 0;
      for (size_t i = 0; i < plen && i < 8; i++)  a = a * 10 + (data[1 + i] % 10);
      for (size_t i = 8; i < plen && i < 16; i++) b = b * 10 + (data[1 + i] % 10);
      snprintf(fallback, sizeof(fallback), "[%ldE%ld, %ldE-%ld]", a, b, b, a);
      jv arr = jv_parse(fallback);
      if (jv_is_valid(arr)) {
        jq_start(jq, arr, 0);
        jv r;
        while (jv_is_valid(r = jq_next(jq)))
          jv_free(r);
        jv_free(r);
      } else {
        jv_free(arr);
      }
    }
  }

  jq_teardown(&jq);
  free(input_text);
  return 0;
}