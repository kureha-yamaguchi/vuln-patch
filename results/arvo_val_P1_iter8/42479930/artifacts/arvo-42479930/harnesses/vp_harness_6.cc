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

extern "C" int directory_list_generator(struct coro *, void *)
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
    /* Carve the template text: whole input is the template string.
     * Same bytes-to-string mapping as the reference harness (NUL-terminated
     * copy of the fuzz bytes, no re-encoding, no length prefix) so the
     * recorded PoC remains a valid seed. */
    if (size == 0)
        return 0;

    size_t n = size;
    if (n > 32767)
        n = 32767;

    char *copy = (char *)malloc(n + 1);
    if (!copy)
        return 0;
    memcpy(copy, data, n);
    copy[n] = '\0';

    /* NEW ROUTE: drive the same bytes through lwan_tpl_compile_string,
     * the non-const public wrapper (default flags, not CONST_TEMPLATE).
     * This is the H5 variant: lexeme ownership differs, which changes
     * chunk flags and free behaviour around the same (possibly
     * unterminated) chunk array that post_process_template walks. */
    struct lwan_tpl *tpl_nonconst = NULL;
    try {
        tpl_nonconst = lwan_tpl_compile_string(copy, file_list_desc);
    } catch (...) {
        free(copy);
        return 0;
    }

    /* Also compile the SAME text with CONST_TEMPLATE flags via the full
     * entry point. Both paths run parse_string -> parser_shutdown ->
     * post_process_template on the identical template text; only the
     * template-flag mode differs. A correct implementation must agree on
     * whether the template is well-formed enough to compile: the flag
     * governs lexeme/chunk ownership, not parse validity. If one mode
     * accepts and the other rejects the exact same bytes, that is a real
     * disagreement in the parser/post-process contract. */
    struct lwan_tpl *tpl_const = NULL;
    try {
        tpl_const = lwan_tpl_compile_string_full(
            copy, file_list_desc, LWAN_TPL_FLAG_CONST_TEMPLATE);
    } catch (...) {
        if (tpl_nonconst)
            lwan_tpl_free(tpl_nonconst);
        free(copy);
        return 0;
    }

    bool ok_nonconst = (tpl_nonconst != NULL);
    bool ok_const = (tpl_const != NULL);

    if (ok_nonconst != ok_const) {
        fprintf(stderr,
                "[oracle:tpl-flag-parity] compile success differs for "
                "identical template text: nonconst=%d const=%d\n",
                (int)ok_nonconst, (int)ok_const);
        /* Free what we own before aborting to keep leak-san quiet-ish;
         * abort is the signal the oracle fired. */
        if (tpl_nonconst)
            lwan_tpl_free(tpl_nonconst);
        if (tpl_const)
            lwan_tpl_free(tpl_const);
        free(copy);
        std::abort();
    }

    if (tpl_nonconst)
        lwan_tpl_free(tpl_nonconst);
    if (tpl_const)
        lwan_tpl_free(tpl_const);

    free(copy);
    return (ok_nonconst || ok_const) ? 1 : 0;
}