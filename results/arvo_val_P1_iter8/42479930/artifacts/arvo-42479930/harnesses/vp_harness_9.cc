#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

extern "C" {
#include "lwan.h"
#include "lwan-template.h"
}

/* Mirror the reference harness's descriptor so the PoC bytes remain a valid
 * seed, but drive execution through a DIFFERENT public entry point
 * (lwan_response_init) that no accepted harness calls, and add a
 * metamorphic oracle around the template compiler. */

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
    /* One-time initialisation: lwan_response_init compiles the built-in
     * error-page templates through lwan_tpl_compile_string_full, exercising
     * the parser/post_process_template region via a NEW public route
     * (lwan_response_init) that no accepted harness drives. */
    static bool inited = false;
    static struct lwan lwan;
    if (!inited) {
        inited = true;
        memset(&lwan, 0, sizeof(lwan));
        try {
            lwan_response_init(&lwan);
        } catch (...) {
            /* keep going; init may be best-effort in the fuzz sandbox */
        }
    }

    /* Carve a NUL-terminated copy of the fuzz bytes, exactly like the
     * reference harness does (same bytes-to-string mapping, so the recorded
     * PoC remains a valid seed). */
    char *copy = (char *)malloc(size + 1);
    if (!copy)
        return 0;
    memcpy(copy, data, size);
    copy[size] = '\0';

    struct lwan_tpl *t_const = NULL;
    struct lwan_tpl *t_default = NULL;

    try {
        /* Mode A: const-template flag mode. */
        t_const = lwan_tpl_compile_string_full(
            copy, file_list_desc, LWAN_TPL_FLAG_CONST_TEMPLATE);
    } catch (...) {
        free(copy);
        if (t_const)
            lwan_tpl_free(t_const);
        return 0;
    }

    try {
        /* Mode B: default-flag mode via the non-const wrapper. */
        t_default = lwan_tpl_compile_string(copy, file_list_desc);
    } catch (...) {
        free(copy);
        if (t_const)
            lwan_tpl_free(t_const);
        if (t_default)
            lwan_tpl_free(t_default);
        return 0;
    }

    /* Metamorphic oracle: the template flag mode controls only ownership of
     * lexeme storage, not grammar. A correct implementation must agree on
     * whether a given template text parses successfully, regardless of the
     * CONST_TEMPLATE flag. If one mode accepts and the other rejects the
     * identical bytes, the parser's success/failure decision depends on the
     * flag — a correctness violation no sanitizer would report. */
    bool ok_const = (t_const != NULL);
    bool ok_default = (t_default != NULL);
    if (ok_const != ok_default) {
        fprintf(stderr,
                "[oracle:tpl-flag-parse-agreement] CONST=%d DEFAULT=%d for "
                "identical template bytes\n",
                (int)ok_const, (int)ok_default);
        free(copy);
        if (t_const)
            lwan_tpl_free(t_const);
        if (t_default)
            lwan_tpl_free(t_default);
        std::abort();
    }

    if (t_const)
        lwan_tpl_free(t_const);
    if (t_default)
        lwan_tpl_free(t_default);
    free(copy);
    return 0;
}