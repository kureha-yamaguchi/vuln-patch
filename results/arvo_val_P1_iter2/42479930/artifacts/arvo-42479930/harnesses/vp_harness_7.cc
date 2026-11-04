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
 * New route into the region:
 *
 * The accepted harnesses all enter through lwan_tpl_compile_string_full()
 * directly.  This harness enters through the sibling public entry point
 * lwan_tpl_compile_string() (src/lib/lwan-template.c:1315), which is in the
 * "uncovered functions to steer toward" list and which no accepted harness
 * calls.  lwan_tpl_compile_string() funnels into the same parse_string /
 * parser_shutdown / post_process_template chain, so it reaches the same
 * root-cause region but along a different, previously-unfuzzed route-in.
 *
 * It also uses a DIFFERENT descriptor table (one built around sequence /
 * iteration variables) so the post_process_template ACTION_START_ITER and
 * ACTION_IF_VARIABLE_NOT_EMPTY scan loops — the exact loops that over-read
 * off the end of the chunk array in the original crash — are exercised with
 * a different set of variable names and offsets than the reference harness.
 *
 * After compiling we additionally drive the template through lwan_tpl_apply()
 * when compilation succeeds, so the fixed build exercises evaluation of the
 * post-processed chunk list (another area the original crash's chunk fixup
 * feeds into).
 */

struct item {
    const char *name;
    const char *value;
    const char *extra;
    struct {
        coro_function_t generator;
        const char *inner_a;
        const char *inner_b;
        int inner_num;
    } loop;
};

static int item_generator(struct coro *, void *)
{
    return 0;
}

#undef TPL_STRUCT
#define TPL_STRUCT struct item
static const struct lwan_var_descriptor item_desc[] = {
    TPL_VAR_STR(name),
    TPL_VAR_STR_ESCAPE(value),
    TPL_VAR_STR(extra),
    TPL_VAR_SEQUENCE(loop,
                     item_generator,
                     ((const struct lwan_var_descriptor[]){
                         TPL_VAR_STR(loop.inner_a),
                         TPL_VAR_STR_ESCAPE(loop.inner_b),
                         TPL_VAR_INT(loop.inner_num),
                         TPL_VAR_SENTINEL,
                     })),
    TPL_VAR_SENTINEL,
};

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    /* NUL-terminated copy of the raw bytes: same bytes-to-API mapping as the
     * reference harness so the recorded PoC remains a valid seed. */
    char *copy = static_cast<char *>(malloc(size + 1));
    if (!copy)
        return 0;
    memcpy(copy, data, size);
    copy[size] = '\0';

    /* NEW ROUTE: enter through lwan_tpl_compile_string() rather than
     * lwan_tpl_compile_string_full().  This is the uncovered public entry
     * point into the same parse_string/parser_shutdown/post_process_template
     * chain. */
    struct lwan_tpl *tpl = lwan_tpl_compile_string(copy, item_desc);

    if (tpl) {
        /* Drive the post-processed chunk array through evaluation as well,
         * exercising the fixed-up ITER / IF-NOT-EMPTY chunks that the
         * original over-read touched. */
        struct item instance;
        memset(&instance, 0, sizeof(instance));
        instance.name = "n";
        instance.value = "v";
        instance.extra = "e";
        instance.loop.generator = item_generator;
        instance.loop.inner_a = "a";
        instance.loop.inner_b = "b";
        instance.loop.inner_num = 0;

        struct lwan_strbuf *out = lwan_tpl_apply(tpl, &instance);
        if (out)
            lwan_strbuf_free(out);

        lwan_tpl_free(tpl);
    }

    free(copy);
    return 0;
}