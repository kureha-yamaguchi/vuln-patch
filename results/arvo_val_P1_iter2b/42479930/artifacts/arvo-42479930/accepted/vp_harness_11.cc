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

    /* Same bytes-to-API mapping as the reference harness: NUL-terminated
     * copy of the raw fuzz input used verbatim as the template string. */
    char *copy = (char *)malloc(size + 1);
    if (!copy)
        return 0;
    memcpy(copy, data, size);
    copy[size] = '\0';

    /* Route 1: compile the template.  This drives the same parse_string ->
     * parser_shutdown -> post_process_template chain the crash lives in,
     * including the ACTION_START_ITER branch when the input contains a
     * sequence/loop section rather than the {{var?}} negation section. */
    struct lwan_tpl *tpl = lwan_tpl_compile_string_full(
        copy, file_list_desc, LWAN_TPL_FLAG_CONST_TEMPLATE);

    if (tpl) {
        /* Route 2 (NEW): actually APPLY the compiled program.  No accepted
         * harness drives the chunk array through lwan_tpl_apply, so the
         * post-processed chunks (the START_ITER / IF_VARIABLE_NOT_EMPTY
         * descriptors fixed up in post_process_template) get walked a second
         * time here, along a path the parse-only harnesses never exercise. */
        struct file_list fl;
        memset(&fl, 0, sizeof(fl));
        fl.full_path = "full";
        fl.rel_path = "rel";
        fl.readme = "readme";
        fl.file_list.generator = directory_list_generator;
        fl.file_list.icon = "icon";
        fl.file_list.icon_alt = "icon_alt";
        fl.file_list.name = "name";
        fl.file_list.type = "type";
        fl.file_list.size = 0;
        fl.file_list.unit = "unit";
        fl.file_list.zebra_class = "zebra";

        struct lwan_strbuf *out = lwan_tpl_apply(tpl, &fl);

        /* Metamorphic oracle: applying the same immutable compiled template
         * twice to the same variables must yield byte-identical output.  A
         * fix that leaves post_process_template patching chunks in a way that
         * is not re-entrant would diverge here without any sanitizer tripping. */
        if (out) {
            struct lwan_strbuf *out2 = lwan_tpl_apply(tpl, &fl);
            if (out2) {
                size_t l1 = lwan_strbuf_get_length(out);
                size_t l2 = lwan_strbuf_get_length(out2);
                const char *b1 = lwan_strbuf_get_buffer(out);
                const char *b2 = lwan_strbuf_get_buffer(out2);
                if (l1 != l2 || (l1 && memcmp(b1, b2, l1) != 0)) {
                    fprintf(stderr,
                            "[oracle:tpl-apply-nondeterministic] "
                            "repeated lwan_tpl_apply produced differing output "
                            "(%zu vs %zu bytes)\n",
                            l1, l2);
                    std::abort();
                }
                /* Uncovered project function: lwan_strbuf_free. */
                lwan_strbuf_free(out2);
            }
            lwan_strbuf_free(out);
        }

        lwan_tpl_free(tpl);
    }

    free(copy);
    return 0;
}