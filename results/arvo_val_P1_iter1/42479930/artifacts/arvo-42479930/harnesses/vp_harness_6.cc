#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

extern "C" {
#include "lwan.h"
#include "lwan-template.h"
}

/* A descriptor shaped like the serve-files directory listing, but reached via
 * the sibling entry point lwan_tpl_compile_string() (no explicit flags), and
 * exercising the ACTION_START_ITER branch of post_process_template through a
 * SEQUENCE variable. This is a different call path into the same region. */

struct seq_item {
    const char *name;
    int count;
};

struct doc {
    const char *title;
    const char *body;
    struct {
        coro_function_t generator;
        const char *name;
        int count;
    } items;
};

static int seq_generator(struct coro *, void *)
{
    return 0;
}

#undef TPL_STRUCT
#define TPL_STRUCT struct doc
static const struct lwan_var_descriptor doc_desc[] = {
    TPL_VAR_STR_ESCAPE(title),
    TPL_VAR_STR(body),
    TPL_VAR_SEQUENCE(items,
                     seq_generator,
                     ((const struct lwan_var_descriptor[]){
                         TPL_VAR_STR(items.name),
                         TPL_VAR_INT(items.count),
                         TPL_VAR_SENTINEL,
                     })),
    TPL_VAR_SENTINEL,
};

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    /* Same bytes-to-API mapping as the reference harness: NUL-terminated
     * template string, no length prefix, no re-encoding. */
    if (size > 32767)
        size = 32767;

    char *tpl_str = (char *)malloc(size + 1);
    if (!tpl_str)
        return 0;
    memcpy(tpl_str, data, size);
    tpl_str[size] = '\0';

    /* Explore BEFORE anchoring: drive the SAME input through the sibling
     * entry point lwan_tpl_compile_string() (uncovered: it forwards to
     * lwan_tpl_compile_string_full with default flags = 0 rather than
     * LWAN_TPL_FLAG_CONST_TEMPLATE). This reaches post_process_template via a
     * different flag state and a SEQUENCE-bearing descriptor, so the
     * ACTION_START_ITER arm is exercised and the stack to any fault differs. */
    struct lwan_tpl *tpl_a =
        lwan_tpl_compile_string(tpl_str, doc_desc);

    /* Metamorphic oracle: template compilation must be deterministic. Two
     * identical compilations of the same source with the same descriptor must
     * agree on success/failure. A divergence indicates parser state leaking
     * across invocations or UB-dependent control flow in the touched region --
     * a wrong-behaviour bug no sanitizer reports on its own. Compute the second
     * side BEFORE freeing the first so neither frees the other's state. */
    struct lwan_tpl *tpl_b =
        lwan_tpl_compile_string(tpl_str, doc_desc);

    bool ok_a = (tpl_a != NULL);
    bool ok_b = (tpl_b != NULL);

    if (ok_a != ok_b) {
        fprintf(stderr,
                "[oracle:tpl_compile_determinism] identical template compiled "
                "to differing success states: first=%d second=%d\n",
                (int)ok_a, (int)ok_b);
        std::abort();
    }

    if (tpl_a)
        lwan_tpl_free(tpl_a);
    if (tpl_b)
        lwan_tpl_free(tpl_b);

    /* Now ANCHOR: drive the same bytes through the other entry point with the
     * CONST_TEMPLATE flag and a different descriptor shape, so if the fix only
     * hardened one arm of post_process_template the overflow still surfaces
     * here along a different path. */
    struct lwan_tpl *tpl_c =
        lwan_tpl_compile_string_full(tpl_str, doc_desc,
                                     LWAN_TPL_FLAG_CONST_TEMPLATE);
    if (tpl_c)
        lwan_tpl_free(tpl_c);

    free(tpl_str);
    return 0;
}