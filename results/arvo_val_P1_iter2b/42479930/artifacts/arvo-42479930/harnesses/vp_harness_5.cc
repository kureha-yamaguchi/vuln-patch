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
    /* Carve a NUL-terminated string from the raw bytes exactly the way the
     * reference harness does: the whole payload is the template string, no
     * length prefix, no re-encoding. This keeps the recorded PoC a valid seed. */
    if (size == 0)
        return 0;

    char *copy = (char *)malloc(size + 1);
    if (!copy)
        return 0;
    memcpy(copy, data, size);
    copy[size] = '\0';

    /* NEW ROUTE: drive the same bytes into the region through the public
     * entry point lwan_tpl_compile_string(), which calls
     * lwan_tpl_compile_string_full() WITHOUT LWAN_TPL_FLAG_CONST_TEMPLATE.
     *
     * This exercises post_process_template / parser_shutdown / parse_string
     * under the non-const flag path: chunk string data is duplicated and the
     * FLAGS_NO_FREE bookkeeping that post_process_template manipulates behaves
     * differently than in the const path the earlier harnesses used. Any
     * out-of-bounds chunk walk in post_process_template that depends on that
     * bookkeeping can surface here along a path the fix may not have hardened. */
    struct lwan_tpl *tpl = lwan_tpl_compile_string(copy, file_list_desc);
    if (tpl)
        lwan_tpl_free(tpl);

    free(copy);
    return tpl ? 1 : 0;
}