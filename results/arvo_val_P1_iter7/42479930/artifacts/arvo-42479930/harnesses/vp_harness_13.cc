#include <stdint.h>
#include <stdio.h>
#include <string.h>

extern "C" {
#include "lwan.h"
#include "lwan-template.h"

/* Defined with external linkage in src/lib/lwan-response.c; its prototype
 * lives in a private header, so declare it here. */
void lwan_response_init(struct lwan *l);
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

/* Number of entries the generator yields for the current input. */
static int g_entries;

int directory_list_generator(struct coro *coro, void *data)
{
    struct file_list *fl = (struct file_list *)data;
    static const char *names[] = {"a.txt", "b<dir>", "c&d", "e\"f"};

    for (int i = 0; i < g_entries; i++) {
        fl->file_list.icon = "icon";
        fl->file_list.icon_alt = "alt";
        fl->file_list.name = names[i & 3];
        fl->file_list.type = (i & 1) ? "directory" : "file";
        fl->file_list.size = i * 1024;
        fl->file_list.unit = "KiB";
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

static struct lwan g_lwan;

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    static char copy[32768];
    static bool initialized = false;
    struct lwan_tpl *tpl;

    if (!initialized) {
        /* New route in: lwan_response_init compiles the built-in error
         * template via lwan_tpl_compile_string_full (must run only once). */
        memset(&g_lwan, 0, sizeof(g_lwan));
        lwan_response_init(&g_lwan);
        initialized = true;
    }

    if (size >= sizeof(copy))
        size = sizeof(copy) - 1;
    memcpy(copy, data, size);
    copy[size] = '\0';

    /* Derive render-time state from the input without altering the bytes. */
    g_entries = (int)(size % 5);

    tpl = lwan_tpl_compile_string_full(copy, file_list_desc,
                                       LWAN_TPL_FLAG_CONST_TEMPLATE);
    if (!tpl)
        return 0;

    struct file_list fl;
    memset(&fl, 0, sizeof(fl));
    fl.full_path = "/srv/www/some/dir";
    fl.rel_path = (size & 1) ? "some/dir" : "";
    fl.readme = (size & 2) ? "README <b>&</b>" : "";
    fl.file_list.generator = directory_list_generator;

    struct lwan_strbuf *out = lwan_tpl_apply(tpl, &fl);
    if (out)
        lwan_strbuf_free(out);

    /* Re-render with the opposite emptiness of rel_path so both branches of
     * any IF_VARIABLE_NOT_EMPTY section exercise their jump targets. */
    fl.rel_path = (size & 1) ? "" : "x";
    out = lwan_tpl_apply(tpl, &fl);
    if (out)
        lwan_strbuf_free(out);

    lwan_tpl_free(tpl);
    return 0;
}