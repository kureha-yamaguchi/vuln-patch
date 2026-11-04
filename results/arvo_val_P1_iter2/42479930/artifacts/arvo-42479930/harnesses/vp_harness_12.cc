#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

extern "C" {
#include "lwan.h"
#include "lwan-template.h"
}

/*
 * Route taken here differs from the accepted set:
 *   - entry point is lwan_tpl_compile_string (the 2-arg public API),
 *     which no accepted harness calls, instead of
 *     lwan_tpl_compile_string_full.
 *   - a DIFFERENT descriptor table is used, so post_process_template's
 *     chunk-matching loops (ACTION_START_ITER / ACTION_IF_VARIABLE_NOT_EMPTY)
 *     walk a different set of variable descriptors than the reference
 *     harness's file_list_desc. The root cause (unterminated scan over the
 *     chunk array when a begin/end chunk pair cannot be matched) is exercised
 *     through variables that only exist in THIS table, so a mismatch
 *     involving them reaches the same faulting scan via a path the fix may
 *     not have hardened.
 */

struct tmpl_ctx {
    const char *alpha;
    const char *beta;
    struct {
        coro_function_t generator;
        const char *inner_a;
        int inner_num;
        const char *inner_b;
    } items;
    struct {
        coro_function_t generator;
        const char *nested_x;
        const char *nested_y;
    } rows;
};

static int items_generator(struct coro *, void *)
{
    return 0;
}

static int rows_generator(struct coro *, void *)
{
    return 0;
}

#undef TPL_STRUCT
#define TPL_STRUCT struct tmpl_ctx
static const struct lwan_var_descriptor tmpl_ctx_desc[] = {
    TPL_VAR_STR_ESCAPE(alpha),
    TPL_VAR_STR(beta),
    TPL_VAR_SEQUENCE(items,
                     items_generator,
                     ((const struct lwan_var_descriptor[]){
                         TPL_VAR_STR(items.inner_a),
                         TPL_VAR_INT(items.inner_num),
                         TPL_VAR_STR_ESCAPE(items.inner_b),
                         TPL_VAR_SENTINEL,
                     })),
    TPL_VAR_SEQUENCE(rows,
                     rows_generator,
                     ((const struct lwan_var_descriptor[]){
                         TPL_VAR_STR(rows.nested_x),
                         TPL_VAR_STR(rows.nested_y),
                         TPL_VAR_SENTINEL,
                     })),
    TPL_VAR_SENTINEL,
};

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    /* Same bytes-to-API mapping as the reference harness: NUL-terminated
     * copy of the raw input, no re-encoding, no length prefix. This keeps
     * the recorded PoC valid as a seed. */
    if (size == 0)
        return 0;

    char *copy = (char *)malloc(size + 1);
    if (!copy)
        return 0;
    memcpy(copy, data, size);
    copy[size] = '\0';

    /* Route 1: the uncovered 2-arg public entry point with a fresh
     * descriptor table. This drives the fuzzed template through
     * parse_string -> parser_shutdown -> post_process_template along a
     * variable set no accepted harness used. */
    struct lwan_tpl *tpl1 = lwan_tpl_compile_string(copy, tmpl_ctx_desc);

    /* Metamorphic oracle: compilation of the same source with the same
     * descriptors must be deterministic in success/failure. Any correct
     * implementation returns success consistently; a divergence indicates
     * state leaking across the compile (e.g. the chunk array / symtab not
     * being reset), which is in the same region as the root cause. */
    struct lwan_tpl *tpl2 = lwan_tpl_compile_string(copy, tmpl_ctx_desc);

    bool ok1 = (tpl1 != nullptr);
    bool ok2 = (tpl2 != nullptr);

    if (ok1 != ok2) {
        fprintf(stderr,
                "[oracle:compile-determinism] identical source compiled to "
                "different success states (%d vs %d)\n",
                (int)ok1, (int)ok2);
        std::abort();
    }

    if (tpl1)
        lwan_tpl_free(tpl1);
    if (tpl2)
        lwan_tpl_free(tpl2);

    free(copy);
    return (ok1 || ok2) ? 1 : 0;
}