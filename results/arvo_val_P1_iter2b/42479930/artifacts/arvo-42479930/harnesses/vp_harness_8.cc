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
    if (size == 0 || size > 65536)
        return 0;

    /* Keep the reference harness's bytes-to-API mapping: the whole input is
     * the NUL-terminated template string. No length prefix, no re-encoding. */
    char *str = static_cast<char *>(malloc(size + 1));
    if (!str)
        return 0;
    memcpy(str, data, size);
    str[size] = '\0';

    /* NEW ROUTE: drive the same bytes through lwan_tpl_compile_string, the
     * sibling public entry point that no accepted harness exercises. It calls
     * lwan_tpl_compile_string_full -> parse_string -> parser_shutdown ->
     * post_process_template with the DEFAULT flag set (not
     * LWAN_TPL_FLAG_CONST_TEMPLATE), so FLAGS_NO_FREE bookkeeping and
     * free_chunk_array run differently than the anchored path. */
    struct lwan_tpl *tpl_a = lwan_tpl_compile_string(str, file_list_desc);

    /* Metamorphic oracle: compilation of the same input must be
     * deterministic. Any correct implementation yields the same
     * compile-success outcome on a repeated call with identical input.
     * A fix that leaves post_process_template's traversal non-deterministic
     * (e.g. walking into stale/overwritten chunk data) could diverge here
     * without crashing on either individual call. */
    struct lwan_tpl *tpl_b = lwan_tpl_compile_string(str, file_list_desc);

    bool ok_a = (tpl_a != nullptr);
    bool ok_b = (tpl_b != nullptr);

    if (ok_a != ok_b) {
        fprintf(stderr,
                "[oracle:tpl-determinism] lwan_tpl_compile_string "
                "disagreed on repeated identical input: %d vs %d\n",
                (int)ok_a, (int)ok_b);
        std::abort();
    }

    if (tpl_a)
        lwan_tpl_free(tpl_a);
    if (tpl_b)
        lwan_tpl_free(tpl_b);

    /* Also exercise the originally-anchored full entry point with the
     * CONST flag, so mutations that only reproduce via that path still
     * reach post_process_template. This runs after the new route above. */
    struct lwan_tpl *tpl_c = lwan_tpl_compile_string_full(
        str, file_list_desc, LWAN_TPL_FLAG_CONST_TEMPLATE);
    if (tpl_c)
        lwan_tpl_free(tpl_c);

    free(str);
    return 0;
}