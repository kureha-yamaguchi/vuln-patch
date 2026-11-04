#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

extern "C" {
#include "lwan.h"
#include "lwan-template.h"
}

struct file_list {
    const char *full_path;
    const char *rel_path;
    const char *readme;
    struct {
        coro_function_t generator;

        const char *icon;
        const char *icon_alt;
        const char *name;
        const char *type;

        int size;
        const char *unit;

        const char *zebra_class;
    } file_list;
};

static int directory_list_generator(struct coro *, void *)
{
    return 0;
}

#undef TPL_STRUCT
#define TPL_STRUCT struct file_list
static const struct lwan_var_descriptor file_list_desc[] = {
    TPL_VAR_STR_ESCAPE(full_path),
    TPL_VAR_STR_ESCAPE(rel_path),
    TPL_VAR_STR_ESCAPE(readme),
    TPL_VAR_SEQUENCE(file_list,
                     directory_list_generator,
                     ((const struct lwan_var_descriptor[]){
                         TPL_VAR_STR(file_list.icon),
                         TPL_VAR_STR(file_list.icon_alt),
                         TPL_VAR_STR(file_list.name),
                         TPL_VAR_STR(file_list.type),
                         TPL_VAR_INT(file_list.size),
                         TPL_VAR_STR(file_list.unit),
                         TPL_VAR_STR(file_list.zebra_class),
                         TPL_VAR_SENTINEL,
                     })),
    TPL_VAR_SENTINEL,
};

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    /* Carve a NUL-terminated template string from the raw bytes, using the
     * exact same bytes-to-API mapping the reference harness uses so the
     * recorded PoC remains a valid seed (no length prefix, no re-encoding). */
    if (size == 0)
        return 0;
    if (size > 32767)
        size = 32767;

    char *tmpl = (char *)malloc(size + 1);
    if (!tmpl)
        return 0;
    memcpy(tmpl, data, size);
    tmpl[size] = '\0';

    /* ---- EXPLORE BEFORE ANCHOR ----
     * Drive the SAME input through the sibling public entry point
     * lwan_tpl_compile_string(), which the existing set does not cover.
     * This routes into parse_string -> parser_shutdown -> post_process_template
     * along a different call stack (lwan_tpl_compile_string ->
     * lwan_tpl_compile_string_full) than the anchored call below.
     *
     * lwan_tpl_compile_string() is documented/implemented as:
     *   lwan_tpl_compile_string_full(string, descriptor, LWAN_TPL_FLAG_CONST_TEMPLATE)
     * so the two calls below are the SAME computation and MUST agree on
     * success/failure for any correct implementation. A disagreement means the
     * parser produced inconsistent results for identical input (e.g. corrupted
     * chunk-array state leaking across the compile), which no sanitizer checks. */
    struct lwan_tpl *tpl_a =
        lwan_tpl_compile_string(tmpl, file_list_desc);

    /* Re-copy: compile paths may read the buffer; keep a pristine second copy
     * so the anchored call sees byte-identical input. */
    char *tmpl2 = (char *)malloc(size + 1);
    if (!tmpl2) {
        if (tpl_a)
            lwan_tpl_free(tpl_a);
        free(tmpl);
        return 0;
    }
    memcpy(tmpl2, data, size);
    tmpl2[size] = '\0';

    /* ---- ANCHOR ---- the original crash path. */
    struct lwan_tpl *tpl_b =
        lwan_tpl_compile_string_full(tmpl2, file_list_desc,
                                     LWAN_TPL_FLAG_CONST_TEMPLATE);

    /* ---- ORACLE ----
     * lwan_tpl_compile_string is a thin wrapper that calls
     * lwan_tpl_compile_string_full with LWAN_TPL_FLAG_CONST_TEMPLATE, i.e.
     * exactly the arguments used for tpl_b. Compilation is deterministic and
     * free of external state, so the two outcomes must agree:
     *   (tpl_a != NULL) == (tpl_b != NULL)
     * If they diverge, the compiler accepted a template on one path and
     * rejected the equivalent template on the other -- a real correctness
     * violation in the post_process_template region that no sanitizer flags. */
    bool ok_a = (tpl_a != nullptr);
    bool ok_b = (tpl_b != nullptr);
    if (ok_a != ok_b) {
        fprintf(stderr,
                "[oracle:compile-equiv] lwan_tpl_compile_string=%d but "
                "lwan_tpl_compile_string_full(CONST_TEMPLATE)=%d for "
                "identical input\n",
                (int)ok_a, (int)ok_b);
        std::abort();
    }

    if (tpl_a)
        lwan_tpl_free(tpl_a);
    if (tpl_b)
        lwan_tpl_free(tpl_b);

    free(tmpl);
    free(tmpl2);
    return 0;
}