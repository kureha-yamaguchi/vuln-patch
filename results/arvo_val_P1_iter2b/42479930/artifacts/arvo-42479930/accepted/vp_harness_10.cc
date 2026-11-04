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
    /* Carve a NUL-terminated string from the raw bytes, exactly the same
     * bytes-to-API mapping the reference harness uses (no length prefix,
     * no re-encoding) so the recorded PoC remains a valid seed. */
    if (size == 0)
        return 0;
    if (size > 32767)
        size = 32767;

    char *copy = (char *)malloc(size + 1);
    if (!copy)
        return 0;
    memcpy(copy, data, size);
    copy[size] = '\0';

    /* NEW ROUTE: drive the PoC through the public lwan_tpl_compile_string()
     * entry point, which no accepted harness exercises. It forwards to
     * lwan_tpl_compile_string_full() WITHOUT LWAN_TPL_FLAG_CONST_TEMPLATE,
     * so FLAGS_NO_FREE handling and the free_chunk_array() cleanup path in
     * parser_shutdown run under a different flag configuration than the
     * const-template path already covered -- same root cause (chunk-array
     * walk past ACTION_LAST in post_process_template), different option
     * path into the region. */
    struct lwan_tpl *tpl = lwan_tpl_compile_string(copy, file_list_desc);
    if (tpl)
        lwan_tpl_free(tpl);

    free(copy);
    return tpl ? 1 : 0;
}