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

int directory_list_generator(struct coro *, void *)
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
    if (size == 0)
        return 0;

    /* Keep the reference harness's bytes->string mapping exactly: the fuzz
     * bytes are the template text, NUL-terminated, no re-encoding.  The PoC
     * ({{rel_path?}}{{/rel_path}}) remains a valid seed. */
    char *copy = (char *)malloc(size + 1);
    if (!copy)
        return 0;
    memcpy(copy, data, size);
    copy[size] = '\0';

    /* NEW ROUTE (H5): drive the same unterminated-array region through the
     * public wrapper lwan_tpl_compile_string, which uses the DEFAULT flag set
     * (not LWAN_TPL_FLAG_CONST_TEMPLATE).  This changes lexeme ownership and
     * the FLAGS_NO_FREE / chunk free behaviour around the same chunk array
     * that post_process_template walks with an unbounded chunk++.  No accepted
     * harness calls this entry point as a distinct mode. */
    struct lwan_tpl *tpl_default = NULL;
    try {
        tpl_default = lwan_tpl_compile_string(copy, file_list_desc);
    } catch (...) {
        free(copy);
        return 0;
    }

    /* Second mode on the SAME input: const-template flag path.  Both public
     * entry points compile the identical text; any correct implementation must
     * agree on whether a given template is well-formed enough to compile.  If
     * one mode decides "success" and the other "failure" for the same bytes,
     * the array-shape / sentinel assumption is being handled inconsistently
     * between modes -- report it as an oracle violation. */
    struct lwan_tpl *tpl_const = NULL;
    try {
        tpl_const = lwan_tpl_compile_string_full(
            copy, file_list_desc, LWAN_TPL_FLAG_CONST_TEMPLATE);
    } catch (...) {
        if (tpl_default)
            lwan_tpl_free(tpl_default);
        free(copy);
        return 0;
    }

    bool ok_default = (tpl_default != NULL);
    bool ok_const = (tpl_const != NULL);

    if (ok_default != ok_const) {
        fprintf(stderr,
                "[oracle:compile-mode-divergence] default=%d const=%d for "
                "identical template\n",
                (int)ok_default, (int)ok_const);
        std::abort();
    }

    /* Idempotence of the decision: recompiling the same text via the default
     * wrapper must yield the same success verdict.  A divergence here means a
     * previous compile mutated shared/static state the parser depends on. */
    struct lwan_tpl *tpl_default2 = NULL;
    try {
        tpl_default2 = lwan_tpl_compile_string(copy, file_list_desc);
    } catch (...) {
        if (tpl_default)
            lwan_tpl_free(tpl_default);
        if (tpl_const)
            lwan_tpl_free(tpl_const);
        free(copy);
        return 0;
    }

    bool ok_default2 = (tpl_default2 != NULL);
    if (ok_default2 != ok_default) {
        fprintf(stderr,
                "[oracle:compile-nondeterminism] first=%d second=%d for "
                "identical template via lwan_tpl_compile_string\n",
                (int)ok_default, (int)ok_default2);
        std::abort();
    }

    if (tpl_default)
        lwan_tpl_free(tpl_default);
    if (tpl_default2)
        lwan_tpl_free(tpl_default2);
    if (tpl_const)
        lwan_tpl_free(tpl_const);

    free(copy);
    return 0;
}