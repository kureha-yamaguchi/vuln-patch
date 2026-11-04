#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include "jq.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  /* Create NUL-terminated string exactly as the reference harness does:
     the whole input is the jq program text, no prefix consumed. */
  char *null_terminated = (char *)malloc(size + 1);
  if (null_terminated == NULL)
    return 0;
  memcpy(null_terminated, (const char *)data, size);
  null_terminated[size] = '\0';

  /* Route 1 (anchor): drive the exact PoC bytes through jq_compile,
     reaching gen_binop -> constant_fold -> jv_cmp -> jvp_number_cmp ->
     decNumberCompare -> decCompareOp -> decCompare -> decUnitCompare. */
  jq_state *jq = jq_init();
  if (jq != NULL) {
    jq_compile(jq, null_terminated);
  }
  jq_teardown(&jq);

  /* Route 2 (new route into the same region): drive the SAME program bytes
     through jq_compile_args with a non-empty named-args object instead of the
     empty object that jq_compile uses. This enters jq_compile_args ->
     load_program -> jq_parse -> yyparse -> gen_binop -> constant_fold along a
     distinct public entry point / argument path (args2obj binding differs),
     re-exercising the decNumber comparison fold on the fixed build where the
     original crash is gone, letting the fuzzer explore from here. */
  jq_state *jq2 = jq_init();
  if (jq2 != NULL) {
    jv named = jv_object();
    named = jv_object_set(named, jv_string("x"), jv_number(5));
    named = jv_object_set(named, jv_string("y"), jv_string("v"));
    jq_compile_args(jq2, null_terminated, named);
  }
  jq_teardown(&jq2);

  free(null_terminated);
  return 0;
}