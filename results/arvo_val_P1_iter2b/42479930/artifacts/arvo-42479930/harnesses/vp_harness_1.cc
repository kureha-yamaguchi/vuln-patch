#include <stdint.h>
#include <stdio.h>
#include <string.h>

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
    /* Carve a NUL-terminated string from the raw bytes, preserving the exact
     * bytes-to-API mapping of the reference harness so the recorded PoC stays
     * a valid seed. */
    static char copy[32768];
    size_t n = size;
    if (n > sizeof(copy) - 1)
        n = sizeof(copy) - 1;
    memcpy(copy, data, n);
    copy[n] = '\0';

    /* Route 1: the full compile entry point used by the reference harness.
     * Drives parse_string -> parser_shutdown -> post_process_template with
     * the CONST_TEMPLATE flag (templates not copied -> same chunk layout as
     * the original crash). */
    struct lwan_tpl *tpl1 = lwan_tpl_compile_string_full(
        copy, file_list_desc, LWAN_TPL_FLAG_CONST_TEMPLATE);
    if (tpl1)
        lwan_tpl_free(tpl1);

    /* Route 2: the sibling public entry point lwan_tpl_compile_string, which
     * reaches the same vulnerable chain via a different flag configuration
     * (no CONST_TEMPLATE). This opens a second path into post_process_template
     * over the identical parsed conditional/iter structure, exercising the
     * forward end-chunk scan under a different chunk-array allocation shape. */
    struct lwan_tpl *tpl2 = lwan_tpl_compile_string(copy, file_list_desc);
    if (tpl2)
        lwan_tpl_free(tpl2);

    return (tpl1 || tpl2) ? 1 : 0;
}