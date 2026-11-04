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

/* Sequence generator: yields 0-2 items so that iteration blocks execute. */
extern "C" int directory_list_generator(struct coro *coro, void *data)
{
    struct file_list *fl = (struct file_list *)data;
    int i;

    for (i = 0; i < 2; i++) {
        fl->file_list.icon = "i";
        fl->file_list.icon_alt = "ia";
        fl->file_list.name = "n";
        fl->file_list.type = "t";
        fl->file_list.size = i;
        fl->file_list.unit = "u";
        fl->file_list.zebra_class = (i & 1) ? "odd" : "even";
        coro_yield(coro, 1);
    }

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
    if (size < 1)
        return 0;

    /* Carve one control byte: decide the compile flag, then treat the
     * remainder as the template text (same bytes-to-API mapping as the
     * reference harness: raw, NUL-terminated, no re-encoding). */
    uint8_t ctrl = data[0];
    const uint8_t *tpl_bytes = data + 1;
    size_t tpl_size = size - 1;

    char *copy = (char *)malloc(tpl_size + 1);
    if (!copy)
        return 0;
    memcpy(copy, tpl_bytes, tpl_size);
    copy[tpl_size] = '\0';

    enum lwan_tpl_flag flags =
        (ctrl & 1) ? LWAN_TPL_FLAG_CONST_TEMPLATE
                   : (enum lwan_tpl_flag)0;

    struct lwan_tpl *tpl =
        lwan_tpl_compile_string_full(copy, file_list_desc, flags);

    if (tpl) {
        struct file_list vars;
        memset(&vars, 0, sizeof(vars));
        vars.full_path = "/tmp/full";
        vars.rel_path = "rel";
        vars.readme = "readme";

        /* NEW ROUTE: lwan_tpl_apply allocates and returns its own strbuf,
         * driving the compiled chunk array through the execution stage via
         * a public entry point no accepted harness exercises. */
        struct lwan_strbuf *out_apply = lwan_tpl_apply(tpl, &vars);

        /* Second independent application through the with-buffer variant so
         * we can cross-check the two public rendering APIs. */
        struct lwan_strbuf buf;
        bool ok = lwan_strbuf_init(&buf);
        struct lwan_strbuf *out_buf = NULL;
        if (ok)
            out_buf = lwan_tpl_apply_with_buffer(tpl, &buf, &vars);

        /* Metamorphic oracle: both public rendering APIs must agree on the
         * output for the same template + the same data. Any correct
         * implementation satisfies this; a divergence (e.g. one path reading
         * past the chunk array and the other not) is a real defect even if no
         * sanitizer fires. */
        if (out_apply && out_buf) {
            size_t la = lwan_strbuf_get_length(out_apply);
            size_t lb = lwan_strbuf_get_length(out_buf);
            const char *pa = lwan_strbuf_get_buffer(out_apply);
            const char *pb = lwan_strbuf_get_buffer(out_buf);
            if (la != lb || (la && memcmp(pa, pb, la) != 0)) {
                fprintf(stderr,
                        "[oracle:apply-vs-apply_with_buffer] rendering "
                        "disagreement: lens %zu vs %zu\n",
                        la, lb);
                std::abort();
            }
        }

        if (out_apply)
            lwan_strbuf_free(out_apply);
        if (ok)
            lwan_strbuf_free(&buf);

        lwan_tpl_free(tpl);
    }

    free(copy);
    return tpl ? 1 : 0;
}