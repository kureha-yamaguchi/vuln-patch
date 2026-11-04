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
 * New route into the region: use the public entry point
 * lwan_tpl_compile_string() (NOT lwan_tpl_compile_string_full) which no
 * accepted harness calls. This reaches parse_string -> parser_shutdown ->
 * post_process_template through a different public API with a different
 * flag set (it passes its own default flags internally, not
 * LWAN_TPL_FLAG_CONST_TEMPLATE), driving the same root-cause code along a
 * path the earlier harnesses did not walk.
 *
 * To exercise post_process_template's chunk-array traversal with a variety
 * of descriptors (so the ACTION_START_ITER / ACTION_IF_VARIABLE_NOT_EMPTY /
 * ACTION_VARIABLE post-processing all get driven) we compile the same bytes
 * against two different descriptor tables as well.
 */

/* A descriptor table that differs from the reference harness: it exposes a
 * nested sequence and both escape and non-escape string variables plus an
 * int, so that the post_process_template rewrite paths for all action kinds
 * are reachable. */
struct doc {
    const char *title;
    const char *body;
    const char *rel_path;
    struct {
        coro_function_t generator;
        const char *name;
        const char *value;
        int count;
    } items;
};

static int doc_items_generator(struct coro *, void *)
{
    return 0;
}

#undef TPL_STRUCT
#define TPL_STRUCT struct doc
static const struct lwan_var_descriptor doc_desc[] = {
    TPL_VAR_STR_ESCAPE(title),
    TPL_VAR_STR(body),
    TPL_VAR_STR_ESCAPE(rel_path),
    TPL_VAR_SEQUENCE(items,
                     doc_items_generator,
                     ((const struct lwan_var_descriptor[]){
                         TPL_VAR_STR(items.name),
                         TPL_VAR_STR_ESCAPE(items.value),
                         TPL_VAR_INT(items.count),
                         TPL_VAR_SENTINEL,
                     })),
    TPL_VAR_SENTINEL,
};

/* A minimal single-variable descriptor: a different symbol table shape, so
 * the symtab_push/pop and chunk-array sizing hit different sizes than the
 * reference harness. */
struct mini {
    const char *rel_path;
};

#undef TPL_STRUCT
#define TPL_STRUCT struct mini
static const struct lwan_var_descriptor mini_desc[] = {
    TPL_VAR_STR_ESCAPE(rel_path),
    TPL_VAR_SENTINEL,
};

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    /* Carve a NUL-terminated string from the raw bytes, exactly the same
     * bytes-to-API mapping as the reference harness (no length prefix, no
     * re-encoding), so the recorded PoC is a valid seed. */
    char *str = (char *)malloc(size + 1);
    if (!str)
        return 0;
    memcpy(str, data, size);
    str[size] = '\0';

    /* Route 1: the under-fuzzed public entry point lwan_tpl_compile_string().
     * This drives the same input into parse_string/parser_shutdown/
     * post_process_template but through an API no accepted harness exercises,
     * and with the library's internal default flags rather than
     * LWAN_TPL_FLAG_CONST_TEMPLATE. */
    struct lwan_tpl *tpl1 = lwan_tpl_compile_string(str, doc_desc);
    if (tpl1)
        lwan_tpl_free(tpl1);

    /* Route 2: same entry point, a minimally-shaped descriptor (single var).
     * This exercises post_process_template with a differently-sized chunk
     * array and a smaller symbol table — the same root-cause region, a
     * different traversal. */
    struct lwan_tpl *tpl2 = lwan_tpl_compile_string(str, mini_desc);
    if (tpl2)
        lwan_tpl_free(tpl2);

    free(str);
    return 0;
}