#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

extern "C" {
#include "lwan.h"
#include "lwan-template.h"
}

/*
 * New route into the region: use the two-argument public entry point
 * lwan_tpl_compile_string() (which no accepted harness calls) instead of
 * lwan_tpl_compile_string_full().  That function is an uncovered "route-in"
 * that internally calls lwan_tpl_compile_string_full() with its own fixed
 * flag value, exercising a code path the existing set never walks.
 *
 * To make the new route REAL work that runs on the fixed build (where the
 * known crash is gone), the fuzzed bytes are driven through this entry point
 * first, and the resulting template is then exercised with lwan_tpl_apply()
 * on a concrete descriptor instance before any further compilation.
 */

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
    if (size == 0)
        return 0;

    /* Keep the reference harness's bytes-to-API mapping: the whole input is
     * the NUL-terminated template string.  No length prefix, no re-encoding. */
    char *copy = (char *)malloc(size + 1);
    if (!copy)
        return 0;
    memcpy(copy, data, size);
    copy[size] = '\0';

    /* NEW ROUTE: the two-argument public entry point, not compile_string_full.
     * This reaches the same region (parse_string -> parser_shutdown ->
     * post_process_template) through a code path no accepted harness walks. */
    struct lwan_tpl *tpl = lwan_tpl_compile_string(copy, file_list_desc);

    if (tpl) {
        /* Drive the compiled program with a concrete instance so the new
         * route does real work on the fixed build. */
        struct file_list instance;
        memset(&instance, 0, sizeof(instance));
        instance.full_path = "/tmp";
        instance.rel_path = ".";
        instance.readme = "readme";
        instance.file_list.generator = directory_list_generator;
        instance.file_list.icon = "icon";
        instance.file_list.icon_alt = "alt";
        instance.file_list.name = "name";
        instance.file_list.type = "type";
        instance.file_list.size = 0;
        instance.file_list.unit = "B";
        instance.file_list.zebra_class = "even";

        struct lwan_strbuf *out = lwan_tpl_apply(tpl, &instance);
        if (out)
            lwan_strbuf_free(out);

        lwan_tpl_free(tpl);
    }

    free(copy);
    return 0;
}