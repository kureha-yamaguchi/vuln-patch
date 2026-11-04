#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include "jq.h"

/* Drive the fuzzed bytes as a jq program, then also execute it so the
 * number-comparison region is reached through the runtime builtins
 * (order_cmp / sort_cmp / jv_cmp -> jvp_number_cmp -> decNumberCompare)
 * in addition to the parse-time constant_fold path. This opens the
 * jq_start/jq_next execution route that no accepted harness takes. */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  /* keep the reference harness's bytes->API mapping: NUL-terminated string */
  char *null_terminated = (char *)malloc(size + 1);
  if (!null_terminated) return 0;
  memcpy(null_terminated, (const char *)data, size);
  null_terminated[size] = '\0';

  /* Route 1: the anchored parse-time path (constant_fold -> jv_cmp).
   * This reproduces the known route when the PoC is fed directly. */
  jq_state *jq = jq_init();
  if (jq != NULL) {
    if (jq_compile(jq, null_terminated)) {
      /* Compiled OK: drive execution so runtime comparisons fire too. */
      jv input = jv_null();
      jq_start(jq, input, 0);
      jv result;
      int guard = 0;
      while (jv_is_valid(result = jq_next(jq))) {
        jv_free(result);
        if (++guard > 1024) break;   /* bound unbounded generators */
      }
      jv_free(result);
    }
  }
  jq_teardown(&jq);

  /* Route 2: wrap the fuzzed text so the number comparison becomes a
   * RUNTIME comparison over array elements, forcing the engine to call
   * the sort/compare builtins (order_cmp / sort_cmp paths) rather than
   * folding at parse time. The wrapped program feeds the same decNumber
   * compare region along a different call chain. */
  {
    static const char pfx[] = "[";
    static const char sfx[] = "] | sort | min // first(.[]?)";
    size_t wlen = sizeof(pfx) - 1 + size + sizeof(sfx) - 1;
    char *wrapped = (char *)malloc(wlen + 1);
    if (wrapped) {
      size_t off = 0;
      memcpy(wrapped + off, pfx, sizeof(pfx) - 1); off += sizeof(pfx) - 1;
      memcpy(wrapped + off, data, size);           off += size;
      memcpy(wrapped + off, sfx, sizeof(sfx) - 1);  off += sizeof(sfx) - 1;
      wrapped[off] = '\0';

      jq_state *jq2 = jq_init();
      if (jq2 != NULL) {
        if (jq_compile(jq2, wrapped)) {
          jv input = jv_null();
          jq_start(jq2, input, 0);
          jv result;
          int guard = 0;
          while (jv_is_valid(result = jq_next(jq2))) {
            jv_free(result);
            if (++guard > 1024) break;
          }
          jv_free(result);
        }
      }
      jq_teardown(&jq2);
      free(wrapped);
    }
  }

  free(null_terminated);
  return 0;
}