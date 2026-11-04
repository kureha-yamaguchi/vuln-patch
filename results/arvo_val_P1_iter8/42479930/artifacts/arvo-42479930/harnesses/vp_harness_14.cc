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
    /* Return false immediately: no iteration bodies are ever executed,
     * so the coroutine/sequence execution engine is never driven. */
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
    /* Keep the reference harness's bytes-to-API mapping verbatim: the raw
     * fuzz bytes become a NUL-terminated template string, no re-encoding,
     * so the recorded PoC remains a valid seed. */
    static char copy[32768];
    if (size > sizeof(copy) - 1)
        size = sizeof(copy) - 1;
    memcpy(copy, data, size);
    copy[size] = '\0';

    /* ROUTE 1 (anchor): the original crash path via the CONST compile.
     * This is the call that drives post_process_template's unbounded walk. */
    struct lwan_tpl *tpl_const = NULL;
    try {
        tpl_const = lwan_tpl_compile_string_full(
            copy, file_list_desc, LWAN_TPL_FLAG_CONST_TEMPLATE);
    } catch (...) {
        return 0;
    }

    /* ROUTE 2 (new driver): the sibling public entry point
     * lwan_tpl_compile_string, which selects a DIFFERENT flag set
     * (non-const; lexeme ownership / chunk FLAGS_NO_FREE differs, H5).
     * This exercises the same parser/post_process region with distinct
     * free semantics around the same potentially-unterminated array. */
    struct lwan_tpl *tpl_default = NULL;
    try {
        tpl_default = lwan_tpl_compile_string(copy, file_list_desc);
    } catch (...) {
        if (tpl_const)
            lwan_tpl_free(tpl_const);
        return 0;
    }

    /* METAMORPHIC ORACLE (check no sanitizer performs):
     * The template grammar does not depend on LWAN_TPL_FLAG_CONST_TEMPLATE.
     * Compilation success/failure is a pure property of the template text
     * and descriptor; the const/non-const flag only affects storage
     * ownership of lexemes, never whether the program is well-formed.
     * Therefore any correct implementation must AGREE on acceptance for the
     * same input across the two flag modes. A disagreement means one flag
     * path walked/terminated the chunk array differently from the other
     * (the exact asymmetry the root cause is about: an unterminated array
     * surviving one shutdown path but not the other). */
    bool ok_const = (tpl_const != NULL);
    bool ok_default = (tpl_default != NULL);

    if (ok_const != ok_default) {
        fprintf(stderr,
                "[oracle:tpl-flag-acceptance] const=%d default=%d disagree "
                "for identical template text\n",
                (int)ok_const, (int)ok_default);
        /* Clean up what we own before trapping, to keep ASAN output tidy. */
        if (tpl_const)
            lwan_tpl_free(tpl_const);
        if (tpl_default)
            lwan_tpl_free(tpl_default);
        std::abort();
    }

    /* Teardown. Never touch the sequence execution engine (no apply). */
    try {
        if (tpl_const)
            lwan_tpl_free(tpl_const);
        if (tpl_default)
            lwan_tpl_free(tpl_default);
    } catch (...) {
        return 0;
    }

    return (ok_const || ok_default) ? 1 : 0;
}