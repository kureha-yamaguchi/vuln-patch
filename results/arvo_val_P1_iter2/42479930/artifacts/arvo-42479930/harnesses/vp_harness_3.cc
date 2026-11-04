#include <stdint.h>
#include <stdio.h>
#include <string.h>

extern "C" {
#include "lwan.h"
#include "lwan-template.h"
}

#include <stdlib.h>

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

static int g_iterations;

/* Generator that yields a bounded number of items so that the iteration
 * chunks (whose chunk_descriptor pointers are set up by
 * post_process_template) are actually walked during apply. */
static int bounded_list_generator(struct coro *coro, void *data)
{
    struct file_list *fl = (struct file_list *)data;
    static const char *names[] = {"a", "<b>", "&c\"", ""};

    for (int i = 0; i < g_iterations; i++) {
        fl->file_list.icon = names[i & 3];
        fl->file_list.icon_alt = names[(i + 1) & 3];
        fl->file_list.name = names[(i + 2) & 3];
        fl->file_list.type = names[(i + 3) & 3];
        fl->file_list.size = i * 7;
        fl->file_list.unit = "kB";
        fl->file_list.zebra_class = (i & 1) ? "odd" : "even";

        if (coro_yield(coro, 1))
            break;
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
                     bounded_list_generator,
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

static void fill_vars(struct file_list *fl, const char *copy, size_t size)
{
    memset(fl, 0, sizeof(*fl));
    fl->full_path = "/srv/<www>&\"x\"";
    /* Use the fuzz text itself as a variable value: exercises escaping. */
    fl->rel_path = copy;
    fl->readme = (size & 1) ? "" : "readme";
    fl->file_list.generator = bounded_list_generator;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    static char copy[32768];
    struct lwan_tpl *tpl;

    if (size >= sizeof(copy))
        size = sizeof(copy) - 1;
    memcpy(copy, data, size);
    copy[size] = '\0';

    /* Same bytes-to-API mapping as the reference harness. */
    tpl = lwan_tpl_compile_string_full(copy, file_list_desc,
                                       LWAN_TPL_FLAG_CONST_TEMPLATE);
    if (!tpl)
        return 0;

    /* New route: actually execute the post-processed program, walking the
     * chunk_descriptor->chunk pointers computed by post_process_template. */
    g_iterations = (int)(size % 4);

    struct file_list vars1;
    fill_vars(&vars1, copy, size);
    struct lwan_strbuf *out1 = lwan_tpl_apply(tpl, &vars1);

    struct file_list vars2;
    fill_vars(&vars2, copy, size);
    struct lwan_strbuf *out2 = lwan_tpl_apply(tpl, &vars2);

    if (out1 && out2) {
        size_t l1 = lwan_strbuf_get_length(out1);
        size_t l2 = lwan_strbuf_get_length(out2);
        const char *b1 = lwan_strbuf_get_buffer(out1);
        const char *b2 = lwan_strbuf_get_buffer(out2);

        if (l1 != l2 || (l1 && memcmp(b1, b2, l1) != 0)) {
            fprintf(stderr,
                    "[oracle:tpl-apply-nondeterministic] same template and "
                    "variables gave different output (%zu vs %zu bytes)\n",
                    l1, l2);
            abort();
        }
    } else if ((out1 == NULL) != (out2 == NULL)) {
        fprintf(stderr,
                "[oracle:tpl-apply-inconsistent] one apply failed, other "
                "succeeded\n");
        abort();
    }

    if (out1)
        lwan_strbuf_free(out1);
    if (out2)
        lwan_strbuf_free(out2);

    lwan_tpl_free(tpl);
    return 0;
}