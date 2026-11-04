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
    /* Carve a NUL-terminated string from the raw bytes exactly as the
     * reference harness does: no length prefix, no re-encoding. The PoC
     * seed stays a valid seed. */
    if (size == 0)
        return 0;

    char *copy = (char *)malloc(size + 1);
    if (!copy)
        return 0;
    memcpy(copy, data, size);
    copy[size] = '\0';

    /* NEW ROUTE: drive the same bytes through lwan_tpl_compile_string, the
     * public entry point that no accepted harness exercises. It forwards to
     * lwan_tpl_compile_string_full WITHOUT LWAN_TPL_FLAG_CONST_TEMPLATE, so
     * post_process_template walks the same chunk array but down the
     * FLAGS_NO_FREE-clearing / non-const path -- a distinct route into the
     * crash region through the same root cause. */
    struct lwan_tpl *tpl_nonconst =
        lwan_tpl_compile_string(copy, file_list_desc);

    /* Second, drive the identical bytes through the const path. Both are
     * thin wrappers over parse_string / post_process_template; any correct
     * implementation must AGREE on whether the template compiles, because
     * the only difference is the free-ownership flag, which does not change
     * grammatical validity. A disagreement means post-processing took a
     * materially different control path for the two flag settings -- exactly
     * the kind of divergence the reported overflow lives next to. */
    struct lwan_tpl *tpl_const =
        lwan_tpl_compile_string_full(copy, file_list_desc,
                                     LWAN_TPL_FLAG_CONST_TEMPLATE);

    bool ok_nonconst = tpl_nonconst != nullptr;
    bool ok_const = tpl_const != nullptr;

    if (ok_nonconst != ok_const) {
        fprintf(stderr,
                "[oracle:tpl-flag-divergence] lwan_tpl_compile_string "
                "succeeded=%d but const path succeeded=%d for identical "
                "template bytes\n",
                (int)ok_nonconst, (int)ok_const);
        std::abort();
    }

    if (tpl_nonconst)
        lwan_tpl_free(tpl_nonconst);
    if (tpl_const)
        lwan_tpl_free(tpl_const);

    free(copy);
    return (ok_nonconst || ok_const) ? 1 : 0;
}