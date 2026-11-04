#include <stdint.h>
#include <stdio.h>
#include <string.h>

extern "C" {
#include "lwan.h"
#include "lwan-template.h"
}

#include <cstddef>
#include <cstdlib>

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

static void fill_vars(struct file_list *vars)
{
    memset(vars, 0, sizeof(*vars));
    vars->full_path = "/full/<path>&\"x\"";
    vars->rel_path = "rel'path";
    vars->readme = "";
    vars->file_list.generator = directory_list_generator;
    vars->file_list.icon = "icon";
    vars->file_list.icon_alt = "alt";
    vars->file_list.name = "name";
    vars->file_list.type = "type";
    vars->file_list.size = 42;
    vars->file_list.unit = "kB";
    vars->file_list.zebra_class = "odd";
}

/* Compile, then render twice (render path after post_process_template
 * rewrote chunk->data into chunk_descriptors). Rendering is a pure function
 * of (template, variables), so the two outputs must match. */
static void compile_and_render(const char *text, int flags_variant)
{
    struct lwan_tpl *tpl = lwan_tpl_compile_string_full(
        text, file_list_desc,
        flags_variant ? LWAN_TPL_FLAG_CONST_TEMPLATE : (enum lwan_tpl_flag)0);
    if (!tpl)
        return;

    struct file_list vars;
    fill_vars(&vars);

    struct lwan_strbuf *a = lwan_tpl_apply(tpl, &vars);
    struct lwan_strbuf *b = lwan_tpl_apply(tpl, &vars);

    if (a && b) {
        size_t la = lwan_strbuf_get_length(a);
        size_t lb = lwan_strbuf_get_length(b);
        if (la != lb ||
            (la && memcmp(lwan_strbuf_get_buffer(a),
                          lwan_strbuf_get_buffer(b), la) != 0)) {
            fprintf(stderr,
                    "[oracle:tpl-render-determinism] two renders of the same "
                    "template with same vars differ (%zu vs %zu)\n",
                    la, lb);
            std::abort();
        }
    }

    if (a)
        lwan_strbuf_free(a);
    if (b)
        lwan_strbuf_free(b);

    lwan_tpl_free(tpl);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size > 32767)
        size = 32767;

    /* Anchor: same bytes-to-API mapping as the reference harness. */
    char *copy = (char *)malloc(size + 1);
    if (!copy)
        return 0;
    memcpy(copy, data, size);
    copy[size] = '\0';

    compile_and_render(copy, 1);

    /* H3 container: splice the fuzz text between back-to-back empty
     * sections, so adjacent/empty sections sit at start and at EOF. */
    static const char *const prefixes[] = {
        "{{rel_path?}}{{/rel_path?}}",
        "{{#file_list}}{{/file_list}}",
        "{{rel_path?}}{{#file_list}}{{/file_list}}{{/rel_path?}}",
        "",
    };
    static const char *const suffixes[] = {
        "{{#file_list}}{{/file_list}}",
        "{{rel_path?}}{{/rel_path?}}",
        "{{^rel_path?}}{{/rel_path?}}",
        "{{rel_path?}}{{#file_list}}{{/file_list}}{{/rel_path?}}",
    };

    unsigned sel = size ? data[0] : 0;
    const char *pre = prefixes[sel & 3];
    const char *suf = suffixes[(sel >> 2) & 3];
    int const_flag = (sel >> 4) & 1;

    size_t lp = strlen(pre), ls = strlen(suf);
    char *wrapped = (char *)malloc(lp + size + ls + 1);
    if (wrapped) {
        memcpy(wrapped, pre, lp);
        memcpy(wrapped + lp, copy, size);
        memcpy(wrapped + lp + size, suf, ls);
        wrapped[lp + size + ls] = '\0';

        compile_and_render(wrapped, const_flag);
        free(wrapped);
    }

    free(copy);
    return 0;
}