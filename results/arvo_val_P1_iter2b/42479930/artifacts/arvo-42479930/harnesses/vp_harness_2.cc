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

    /* Preserve the reference harness's bytes-to-API mapping: the fuzzed
     * bytes are copied verbatim into a NUL-terminated buffer and passed
     * straight to the template compiler.  No length prefix, no re-encoding,
     * so the recorded PoC remains a valid seed. */
    size_t len = size;
    if (len > 32767)
        len = 32767;

    char *copy = (char *)malloc(len + 1);
    if (!copy)
        return 0;
    memcpy(copy, data, len);
    copy[len] = '\0';

    /* NEW ROUTE: drive the same bytes through the two-argument public
     * wrapper lwan_tpl_compile_string(), which no accepted harness calls.
     * It funnels into lwan_tpl_compile_string_full() with flags == 0,
     * i.e. WITHOUT LWAN_TPL_FLAG_CONST_TEMPLATE.  That exercises the same
     * parse_string -> parser_shutdown -> post_process_template chain under
     * a different FLAGS_NO_FREE / chunk-ownership regime, so the unbounded
     * chunk++ scan in post_process_template is reached along a path the fix
     * (if it only touched the const-template case) may not have hardened. */
    struct lwan_tpl *tpl_nonconst =
        lwan_tpl_compile_string(copy, file_list_desc);
    if (tpl_nonconst)
        lwan_tpl_free(tpl_nonconst);

    /* ANCHOR: reproduce the original route with the exact flags the PoC was
     * shaped for, so the recorded crash still fires on the vulnerable build,
     * and on a fixed build we have already explored the new route above. */
    struct lwan_tpl *tpl_const = lwan_tpl_compile_string_full(
        copy, file_list_desc, LWAN_TPL_FLAG_CONST_TEMPLATE);
    if (tpl_const)
        lwan_tpl_free(tpl_const);

    free(copy);

    return (tpl_nonconst || tpl_const) ? 1 : 0;
}