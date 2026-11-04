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

/* Number of entries the sequence generator yields for the current input.
 * Derived from the fuzz input so libFuzzer can vary it. */
static int g_n_entries;

int directory_list_generator(struct coro *coro, void *data)
{
    struct file_list *fl = (struct file_list *)data;
    static const char *names[] = {"a.txt", "<b>&\"c\"", "", "dir/"};
    static const char *types[] = {"text/plain", "", "x<y>", "inode/directory"};

    for (int i = 0; i < g_n_entries; i++) {
        fl->file_list.icon = "icon";
        fl->file_list.icon_alt = (i & 1) ? "" : "alt";
        fl->file_list.name = names[i & 3];
        fl->file_list.type = types[(i >> 1) & 3];
        fl->file_list.size = i * 1024;
        fl->file_list.unit = (i & 1) ? "KiB" : "";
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

static void fill_vars(struct file_list *fl, uint8_t sel)
{
    memset(fl, 0, sizeof(*fl));
    fl->full_path = "/srv/www/<full>&path";
    /* Vary emptiness of the strings so if-not-empty sections take both arms. */
    fl->rel_path = (sel & 1) ? "" : "rel/<path>&\"q\"";
    fl->readme = (sel & 2) ? "" : "README <b>contents</b>";
    fl->file_list.generator = directory_list_generator;
}

/* Render tpl with fresh variables; returns malloc'd copy of output or NULL. */
static char *render(struct lwan_tpl *tpl, uint8_t sel, size_t *out_len)
{
    struct file_list fl;
    fill_vars(&fl, sel);

    struct lwan_strbuf *buf = lwan_tpl_apply(tpl, &fl);
    if (!buf) {
        *out_len = 0;
        return NULL;
    }

    size_t len = lwan_strbuf_get_length(buf);
    char *copy = (char *)malloc(len + 1);
    if (copy) {
        memcpy(copy, lwan_strbuf_get_buffer(buf), len);
        copy[len] = '\0';
    }
    lwan_strbuf_free(buf);
    *out_len = len;
    return copy;
}

static struct lwan g_lwan;

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    static char copy[32768];
    static bool initialized;
    struct lwan_tpl *tpl;

    if (!initialized) {
        /* New route into lwan_tpl_compile_string_full: the library's own
         * default-response template compile (error_template unset). */
        memset(&g_lwan, 0, sizeof(g_lwan));
        lwan_response_init(&g_lwan);
        initialized = true;
    }

    /* Controlling knobs derived from the input without altering the bytes
     * handed to the template compiler. */
    uint8_t sel = size ? data[size - 1] : 0;
    g_n_entries = (int)(sel >> 2) & 7;

    if (size >= sizeof(copy))
        size = sizeof(copy) - 1;
    memcpy(copy, data, size);
    copy[size] = '\0';

    /* Anchor: same bytes-to-API mapping as the reference harness. */
    tpl = lwan_tpl_compile_string_full(copy, file_list_desc,
                                       LWAN_TPL_FLAG_CONST_TEMPLATE);

    /* Equivalent compile in non-const mode (text chunks copied). */
    struct lwan_tpl *tpl2 = lwan_tpl_compile_string(copy, file_list_desc);

    if ((tpl == NULL) != (tpl2 == NULL)) {
        fprintf(stderr,
                "[oracle:const-vs-copy-compile] const=%p copy=%p disagree\n",
                (void *)tpl, (void *)tpl2);
        abort();
    }

    if (tpl && tpl2) {
        size_t len1 = 0, len2 = 0, len3 = 0;
        char *out1 = render(tpl, sel, &len1);
        char *out2 = render(tpl2, sel, &len2);
        /* Re-render the first template: rendering must be repeatable. */
        char *out3 = render(tpl, sel, &len3);

        if (out1 && out2 &&
            (len1 != len2 || memcmp(out1, out2, len1) != 0)) {
            fprintf(stderr,
                    "[oracle:const-vs-copy-render] outputs differ (%zu vs %zu)\n",
                    len1, len2);
            abort();
        }
        if (out1 && out3 &&
            (len1 != len3 || memcmp(out1, out3, len1) != 0)) {
            fprintf(stderr,
                    "[oracle:render-repeatable] outputs differ (%zu vs %zu)\n",
                    len1, len3);
            abort();
        }

        free(out1);
        free(out2);
        free(out3);
    }

    if (tpl2)
        lwan_tpl_free(tpl2);
    if (tpl)
        lwan_tpl_free(tpl);

    return 0;
}