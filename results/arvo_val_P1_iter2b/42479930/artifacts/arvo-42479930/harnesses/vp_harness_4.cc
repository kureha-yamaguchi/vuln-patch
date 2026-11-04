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
    /* Carve a NUL-terminated template string straight from the fuzz input,
     * keeping the reference harness's bytes->string mapping so the recorded
     * PoC stays valid as a seed. */
    if (size == 0)
        return 0;
    if (size > 32767)
        size = 32767;

    char *str = (char *)malloc(size + 1);
    if (!str)
        return 0;
    memcpy(str, data, size);
    str[size] = '\0';

    /* ROUTE-IN: lwan_tpl_compile_string is a distinct public entry point that
     * no accepted harness drives. It wraps lwan_tpl_compile_string_full with
     * LWAN_TPL_FLAG_CONST_TEMPLATE internally, reaching the exact same
     * parse_string -> parser_shutdown -> post_process_template region, but via
     * a call path the current set never walks. Drive the PoC bytes through it
     * first so that on a fixed build the whole harness continues to run. */
    struct lwan_tpl *tpl_a = lwan_tpl_compile_string(str, file_list_desc);

    /* ORACLE: the two public compile entry points must agree on whether a
     * given template is well-formed. lwan_tpl_compile_string is defined to be
     * lwan_tpl_compile_string_full with the CONST_TEMPLATE flag, so for any
     * correct implementation the acceptance decision (NULL vs non-NULL) must
     * be identical for identical input. A fix that only patches one post-
     * processing path, or that changes the acceptance decision unevenly
     * between the two entry points, would be caught here even if it no longer
     * crashes. */
    struct lwan_tpl *tpl_b = lwan_tpl_compile_string_full(
        str, file_list_desc, LWAN_TPL_FLAG_CONST_TEMPLATE);

    bool ok_a = (tpl_a != nullptr);
    bool ok_b = (tpl_b != nullptr);

    if (ok_a != ok_b) {
        fprintf(stderr,
                "[oracle:tpl_entrypoint_disagree] "
                "lwan_tpl_compile_string=%d lwan_tpl_compile_string_full=%d "
                "for identical template/flags\n",
                (int)ok_a, (int)ok_b);
        if (tpl_a)
            lwan_tpl_free(tpl_a);
        if (tpl_b)
            lwan_tpl_free(tpl_b);
        free(str);
        std::abort();
    }

    if (tpl_a)
        lwan_tpl_free(tpl_a);
    if (tpl_b)
        lwan_tpl_free(tpl_b);

    free(str);
    return (ok_a || ok_b) ? 1 : 0;
}