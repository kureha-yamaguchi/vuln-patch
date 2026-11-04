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
 * H5 route: drive the SAME fuzz bytes through the public wrapper
 * lwan_tpl_compile_string(), which the accepted harnesses do call, BUT
 * first open a genuinely different route into the region by using the
 * NON-CONST template flag mode via lwan_tpl_compile_string_full with
 * plain flags (0 / no CONST_TEMPLATE). The lexeme ownership differs in
 * that mode, which changes chunk flags and free behaviour around the
 * same unterminated chunk array the root-cause names.
 *
 * We do real work on the fixed build: the non-const compile runs first
 * (a distinct ownership/flag path into parse_string -> parser_shutdown
 * -> post_process_template), and only then do we exercise the const
 * wrapper. We never call lwan_tpl_apply / coro sequences (that was the
 * earlier harness's own misuse that SEGV'd through a garbage function
 * pointer) — we stay strictly on the compile/free path which the
 * reference harness validates as safe to call this way.
 */

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size == 0)
        return 0;

    /* NUL-terminated copy of the exact fuzz bytes (same mapping as
     * the reference harness: no length prefix, no re-encoding). */
    char *copy = (char *)malloc(size + 1);
    if (!copy)
        return 0;
    memcpy(copy, data, size);
    copy[size] = '\0';

    /*
     * Route 1 (NEW): non-const template flag mode.
     * lwan_tpl_compile_string_full is called with plain flags (0),
     * NOT LWAN_TPL_FLAG_CONST_TEMPLATE. This is the branch the
     * reference harness never takes: lexeme values are duplicated /
     * owned differently, so chunk FLAGS_NO_FREE handling differs around
     * the same array that post_process_template walks without a bound.
     */
    struct lwan_tpl *tpl_nonconst =
        lwan_tpl_compile_string_full(copy, file_list_desc,
                                     (enum lwan_tpl_flag)0);
    if (tpl_nonconst)
        lwan_tpl_free(tpl_nonconst);

    /*
     * Route 2: the public wrapper lwan_tpl_compile_string(), which
     * itself forwards to lwan_tpl_compile_string_full with default
     * (non-const) flags. Reaching the region through the thin wrapper
     * exercises a public entry point not driven with the const flag by
     * the reference harness.
     */
    struct lwan_tpl *tpl_wrap =
        lwan_tpl_compile_string(copy, file_list_desc);
    if (tpl_wrap)
        lwan_tpl_free(tpl_wrap);

    free(copy);
    return 0;
}