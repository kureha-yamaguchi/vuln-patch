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
    /* Keep the reference harness's byte-to-API mapping EXACTLY so the
     * recorded PoC remains a valid seed: whole input, NUL-terminated,
     * no length prefix, no re-encoding. */
    static char copy[32768];

    if (size > sizeof(copy))
        size = sizeof(copy) - 1;
    memcpy(copy, data, size);
    copy[size] = '\0';

    /* ROUTE 1 (anchor): the original path the PoC was shaped for.
     * On the vulnerable build this reproduces the known crash; on the
     * fixed build it must return cleanly and we continue below. */
    struct lwan_tpl *tpl_const =
        lwan_tpl_compile_string_full(copy, file_list_desc,
                                     LWAN_TPL_FLAG_CONST_TEMPLATE);
    bool ok_const = (tpl_const != NULL);

    /* ROUTE 2 (new route into the region): the SAME bytes driven through
     * the sibling public entry point lwan_tpl_compile_string, which uses
     * DEFAULT flags (not CONST_TEMPLATE). This exercises a different flag
     * mode / ownership path through parse_string -> parser_shutdown ->
     * post_process_template -> free_chunk_array (H5-adjacent), a call
     * sequence the anchored reference harness never makes on its own. */
    struct lwan_tpl *tpl_def =
        lwan_tpl_compile_string(copy, file_list_desc);
    bool ok_def = (tpl_def != NULL);

    /* METAMORPHIC ORACLE (win condition #3):
     *
     * The two public compile entry points differ ONLY in the template
     * flags (CONST_TEMPLATE vs default). The CONST flag affects how
     * lexeme storage is owned and freed, NOT whether a template is
     * syntactically well-formed. Any correct implementation must agree
     * on the YES/NO decision "does this template compile?" for both
     * modes: a template that is well-formed is well-formed regardless of
     * who owns the backing bytes, and an unterminated / unmatched chunk
     * array that post_process_template rejects (or over-reads) does so
     * for the same structural reason in both modes.
     *
     * If one mode accepts and the other rejects the identical source,
     * the parser/post-processor reached inconsistent conclusions about
     * the same chunk array shape -- exactly the class of divergence a
     * fix that patched only one flag path (e.g. only the CONST path, or
     * only one exit of parse_string) would introduce. No sanitizer
     * checks this relation. */
    if (ok_const != ok_def) {
        fprintf(stderr,
                "[oracle:tpl-flag-agreement] compile decision diverged: "
                "CONST=%d DEFAULT=%d for identical template source\n",
                (int)ok_const, (int)ok_def);
        /* flush any owned templates before trapping so ASan's leak
         * report does not drown the oracle message; but the trap is the
         * finding. */
        if (tpl_const)
            lwan_tpl_free(tpl_const);
        if (tpl_def)
            lwan_tpl_free(tpl_def);
        std::abort();
    }

    if (tpl_const)
        lwan_tpl_free(tpl_const);
    if (tpl_def)
        lwan_tpl_free(tpl_def);

    return (ok_const || ok_def) ? 1 : 0;
}