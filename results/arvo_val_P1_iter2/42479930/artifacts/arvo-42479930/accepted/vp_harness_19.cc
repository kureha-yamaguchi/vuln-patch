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
    /* Keep the reference harness's byte-to-API mapping exactly: the whole
     * input, copied and NUL-terminated, is the template string. This keeps
     * the recorded PoC a valid seed. */
    static char copy[32768];
    size_t n = size;
    if (n > sizeof(copy) - 1)
        n = sizeof(copy) - 1;
    memcpy(copy, data, n);
    copy[n] = '\0';

    /* NEW ROUTE: enter the region through lwan_tpl_compile_string(), the
     * public wrapper that uses flags == 0 (no LWAN_TPL_FLAG_CONST_TEMPLATE).
     * This drives the same parsed state through post_process_template() /
     * parser_shutdown() / free_chunk_array() with a DIFFERENT FLAGS_NO_FREE
     * disposition than the reference harness, so the chunk-array walk and the
     * chunk-descriptor fixups in post_process_template() run on a distinct
     * ownership configuration. The PoC bytes still reach the same anchored
     * crash site via this different entry point. */
    struct lwan_tpl *tpl_noflag =
        lwan_tpl_compile_string(copy, file_list_desc);

    /* METAMORPHIC ORACLE: the two public compile entry points differ only in
     * the LWAN_TPL_FLAG_CONST_TEMPLATE bit, which governs string ownership,
     * not grammar. Any correct implementation must AGREE on whether a given
     * template is syntactically valid: either both produce a template or both
     * reject it. A fix that suppressed the overflow symptom in one flag path
     * but not the other (or changed accept/reject behaviour between them)
     * would show up here as a disagreement. */
    struct lwan_tpl *tpl_const =
        lwan_tpl_compile_string_full(copy, file_list_desc,
                                     LWAN_TPL_FLAG_CONST_TEMPLATE);

    bool ok_noflag = (tpl_noflag != nullptr);
    bool ok_const = (tpl_const != nullptr);

    if (ok_noflag != ok_const) {
        fprintf(stderr,
                "[oracle:compile-flag-parity] lwan_tpl_compile_string=%d "
                "lwan_tpl_compile_string_full(CONST)=%d disagree on validity\n",
                (int)ok_noflag, (int)ok_const);
        std::abort();
    }

    if (tpl_noflag)
        lwan_tpl_free(tpl_noflag);
    if (tpl_const)
        lwan_tpl_free(tpl_const);

    return 0;
}