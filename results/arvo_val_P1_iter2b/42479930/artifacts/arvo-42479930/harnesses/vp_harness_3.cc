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
    /* Carve a NUL-terminated string from the raw bytes, exactly matching the
     * reference harness's bytes->API mapping so the recorded PoC remains a
     * valid seed. */
    if (size > 32767)
        size = 32767;

    char *copy = (char *)malloc(size + 1);
    if (!copy)
        return 0;
    memcpy(copy, data, size);
    copy[size] = '\0';

    /* NEW ROUTE: lwan_tpl_compile_string -- a distinct public entry point
     * that no accepted harness drives. It does NOT pass
     * LWAN_TPL_FLAG_CONST_TEMPLATE, so the FLAGS_NO_FREE bookkeeping in
     * post_process_template and the subsequent free_chunk_array/free_chunk
     * teardown take a different code path than the CONST variant. Drive the
     * fuzzed bytes through this path first. */
    struct lwan_tpl *tpl_a = lwan_tpl_compile_string(copy, file_list_desc);
    bool ok_a = (tpl_a != nullptr);

    /* Metamorphic / determinism oracle: compiling the identical template with
     * the same descriptor must yield the same compile-success verdict,
     * regardless of which public wrapper is used. The only flag difference is
     * CONST_TEMPLATE, which controls ownership/freeing of chunk data, not
     * whether the template is well-formed. Any correct implementation must
     * agree on acceptance/rejection for a given source string. */
    struct lwan_tpl *tpl_b = lwan_tpl_compile_string_full(
        copy, file_list_desc, LWAN_TPL_FLAG_CONST_TEMPLATE);
    bool ok_b = (tpl_b != nullptr);

    if (ok_a != ok_b) {
        fprintf(stderr,
                "[oracle:compile-agreement] lwan_tpl_compile_string=%d "
                "lwan_tpl_compile_string_full(CONST)=%d disagree on the same "
                "source\n",
                (int)ok_a, (int)ok_b);
        std::abort();
    }

    if (tpl_a)
        lwan_tpl_free(tpl_a);
    if (tpl_b)
        lwan_tpl_free(tpl_b);

    free(copy);

    return (ok_a || ok_b) ? 1 : 0;
}