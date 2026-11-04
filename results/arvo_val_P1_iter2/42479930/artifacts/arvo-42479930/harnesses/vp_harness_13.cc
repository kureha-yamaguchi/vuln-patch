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
    /*
     * Keep the reference harness's exact byte-to-API mapping so the recorded
     * PoC remains a valid seed: the template string is (data, size) copied into
     * a NUL-terminated buffer, nothing consumed, nothing re-encoded.
     *
     * NEW ROUTE: the reference harness always compiles with
     * LWAN_TPL_FLAG_CONST_TEMPLATE. That flag changes how post_process_template
     * treats chunk data ownership (FLAGS_NO_FREE). Here we drive the *same*
     * bytes through the NON-const option path first (a distinct option set into
     * parse_string / parser_shutdown / post_process_template that no accepted
     * harness exercises), then compare its success/failure against the const
     * path as a metamorphic oracle: whether a template compiles must not depend
     * on the CONST_TEMPLATE storage flag, which only governs memory ownership.
     */

    static char copy[32768];
    if (size > sizeof(copy))
        size = sizeof(copy) - 1;
    memcpy(copy, data, size);
    copy[size] = '\0';

    /* First: the uncovered option path -- compile WITHOUT the const flag. */
    struct lwan_tpl *tpl_noconst =
        lwan_tpl_compile_string(copy, file_list_desc);

    /* Second: the const-template option path (the anchored reference call). */
    struct lwan_tpl *tpl_const = lwan_tpl_compile_string_full(
        copy, file_list_desc, LWAN_TPL_FLAG_CONST_TEMPLATE);

    /*
     * Oracle: compilation acceptance is a pure property of the template syntax
     * and the descriptor set; the CONST_TEMPLATE flag is purely a storage /
     * ownership hint. Any correct implementation must accept or reject the same
     * template string under both flag settings. A divergence means the two
     * option paths through post_process_template disagree about validity.
     */
    bool ok_noconst = (tpl_noconst != nullptr);
    bool ok_const = (tpl_const != nullptr);
    if (ok_noconst != ok_const) {
        fprintf(stderr,
                "[oracle:const-flag-divergence] compile acceptance differs: "
                "noconst=%d const=%d\n",
                (int)ok_noconst, (int)ok_const);
        std::abort();
    }

    if (tpl_noconst)
        lwan_tpl_free(tpl_noconst);
    if (tpl_const)
        lwan_tpl_free(tpl_const);

    return (tpl_const || tpl_noconst) ? 1 : 0;
}