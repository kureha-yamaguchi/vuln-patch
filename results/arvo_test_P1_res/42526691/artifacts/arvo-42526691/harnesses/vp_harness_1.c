#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include "jq.h"

/*
 * Root cause: decUnitCompare / decCompare are reached from constant_fold ->
 * jv_cmp -> jvp_number_cmp -> decNumberCompare when the jq parser folds a
 * binary comparison/arithmetic operation over two literal decimal-number
 * constants.  The PoC "5E480463400+9E-6000000099" is exactly such an
 * expression: two number literals with extreme exponents fed to gen_binop,
 * which triggers constant_fold and the decNumber comparison that segfaults.
 *
 * The reference harness drives jq_compile() generically.  Here we keep the
 * identical bytes->string mapping (NUL-terminated copy of the raw input),
 * which is what makes the recorded PoC a valid seed, and then EXPLORE:
 *
 *   1. Compile the fuzzed program string directly (anchor: parser constant
 *      folding of literal binops -> decNumber compare).
 *   2. Wrap the fuzzed bytes in a few comparison / arithmetic expression
 *      templates so that mutations that produce two bare number literals
 *      still land on the gen_binop / constant_fold path even if the raw
 *      input drifts away from a valid "<num> <op> <num>" shape.
 *
 * Each compile is a fresh jq_state so the paths are independent and any
 * crash inside the decNumber comparison region is attributable.
 */

static void try_compile(const char *program) {
    jq_state *jq = jq_init();
    if (jq != NULL) {
        jq_compile(jq, program);
    }
    jq_teardown(&jq);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    /* Cap to keep each iteration cheap; the PoC is tiny. */
    if (size > (1 << 16))
        size = (1 << 16);

    /* NUL-terminated copy of the raw fuzz input -- same mapping the
       reference harness uses, so the recorded PoC stays valid. */
    char *prog = (char *)malloc(size + 1);
    if (prog == NULL)
        return 0;
    memcpy(prog, data, size);
    prog[size] = '\0';

    /* 1) Direct anchor route: fuzzed bytes as the whole jq program. */
    try_compile(prog);

    /* 2) Explore sibling binop folding paths: embed the fuzzed token(s)
       into comparison / arithmetic expression templates so that even
       partially-valid mutations reach gen_binop -> constant_fold ->
       jv_cmp -> decNumberCompare over number literals. */
    {
        static const char *const tmpls[] = {
            "%s < %s",
            "%s > %s",
            "%s == %s",
            "%s <= %s",
            "%s >= %s",
            "%s != %s",
            "%s + %s",
            "%s - %s",
            "%s * %s",
        };
        size_t ntmpl = sizeof(tmpls) / sizeof(tmpls[0]);

        /* Split the input into two halves to feed both operands; this
           lets the fuzzer vary each number literal independently. */
        size_t half = size / 2;
        char *left = (char *)malloc(half + 1);
        char *right = (char *)malloc((size - half) + 1);
        if (left && right) {
            memcpy(left, data, half);
            left[half] = '\0';
            memcpy(right, data + half, size - half);
            right[size - half] = '\0';

            /* Pick a template driven by the first byte so mutations can
               cover all of them. */
            size_t idx = (size > 0 ? data[0] : 0) % ntmpl;
            const char *t = tmpls[idx];

            size_t need = strlen(t) + strlen(left) + strlen(right) + 1;
            char *expr = (char *)malloc(need);
            if (expr) {
                snprintf(expr, need, t, left, right);
                try_compile(expr);
                free(expr);
            }
        }
        free(left);
        free(right);
    }

    free(prog);
    return 0;
}