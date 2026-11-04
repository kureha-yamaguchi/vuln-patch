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

/*
 * H7 route: drive the fuzz bytes through the DEFAULT-flag public entry point
 * lwan_tpl_compile_string() FIRST (non-CONST template mode, a distinct route
 * into parse_string -> parser_shutdown -> post_process_template that no
 * accepted harness primarily walks), then through the CONST-flag wrapper
 * lwan_tpl_compile_string_full().  Both paths exercise the same unterminated-
 * chunk-array assumption in post_process_template, but through different
 * lexeme-ownership / chunk-flag handling (FLAGS_NO_FREE differs between the
 * two flag modes), opening the non-CONST free/cleanup path.
 *
 * Metamorphic oracle: for the SAME template text, whether compilation
 * succeeds must not depend on the CONST_TEMPLATE flag.  The flag only affects
 * how lexeme storage is owned, not whether the grammar is well-formed.  Any
 * correct implementation agrees on success/failure between the two modes.
 * A disagreement is a genuine defect (e.g. a fix that terminates the chunk
 * array on one flag path but not the other), reported as an oracle abort.
 */
extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    /* NUL-terminated copy of the raw fuzz bytes — same bytes-to-API mapping
     * as the reference harness, so the recorded PoC remains a valid seed. */
    char *copy = (char *)malloc(size + 1);
    if (!copy)
        return 0;
    if (size)
        memcpy(copy, data, size);
    copy[size] = '\0';

    struct lwan_tpl *tpl_default = NULL;
    struct lwan_tpl *tpl_const = NULL;

    /* Route 1: default-flag public entry point (non-CONST template mode). */
    try {
        tpl_default = lwan_tpl_compile_string(copy, file_list_desc);
    } catch (...) {
        free(copy);
        return 0;
    }

    /* Route 2: explicit CONST-flag wrapper (the original anchor), driving the
     * same bytes through the alternate ownership/flag handling. */
    try {
        tpl_const = lwan_tpl_compile_string_full(copy, file_list_desc,
                                                 LWAN_TPL_FLAG_CONST_TEMPLATE);
    } catch (...) {
        if (tpl_default)
            lwan_tpl_free(tpl_default);
        free(copy);
        return 0;
    }

    /* Metamorphic oracle: compilation success must be independent of the
     * CONST_TEMPLATE flag for identical template text. */
    bool ok_default = (tpl_default != NULL);
    bool ok_const = (tpl_const != NULL);
    if (ok_default != ok_const) {
        fprintf(stderr,
                "[oracle:const-flag-compile-divergence] default=%d const=%d "
                "for identical template text\n",
                (int)ok_default, (int)ok_const);
        if (tpl_default)
            lwan_tpl_free(tpl_default);
        if (tpl_const)
            lwan_tpl_free(tpl_const);
        free(copy);
        std::abort();
    }

    if (tpl_default)
        lwan_tpl_free(tpl_default);
    if (tpl_const)
        lwan_tpl_free(tpl_const);

    free(copy);
    return (ok_default || ok_const) ? 1 : 0;
}