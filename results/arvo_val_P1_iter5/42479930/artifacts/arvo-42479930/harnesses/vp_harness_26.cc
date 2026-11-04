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

/* A sequence generator that yields a small, deterministic number of items so
 * the ACTION_START_ITER / ACTION_END_ITER branches actually iterate during
 * apply, driving the interpreter through chunk->data (cd->chunk) pointers. */
static int directory_list_generator(struct coro *coro, void *data)
{
    struct file_list *fl = (struct file_list *)data;
    int i = (int)(intptr_t)coro_get_yield_value(coro);

    fl->file_list.icon = "i";
    fl->file_list.icon_alt = "ia";
    fl->file_list.name = "n";
    fl->file_list.type = "t";
    fl->file_list.size = i;
    fl->file_list.unit = "u";
    fl->file_list.zebra_class = (i & 1) ? "odd" : "even";

    if (i >= 2)
        return 0;
    return i + 1;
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
    static char copy[32768];

    if (size == 0)
        return 0;
    if (size > sizeof(copy) - 1)
        size = sizeof(copy) - 1;
    memcpy(copy, data, size);
    copy[size] = '\0';

    /* Anchor: same bytes-to-API mapping as the reference harness. This is the
     * call that reaches parse_string -> parser_shutdown -> post_process_template
     * where the original over-read lives. We do NOT use CONST_TEMPLATE here so
     * the compiled chunks carry a different flag/free path than the reference
     * harness, opening a second route into the same region. */
    struct lwan_tpl *tpl =
        lwan_tpl_compile_string_full(copy, file_list_desc,
                                     (enum lwan_tpl_flag)0);
    if (!tpl)
        return 0;

    /* H3: push the compiled chunk array through the execution stage. If
     * post_process_template over-scanned the array without crashing (or the
     * array is missing its ACTION_LAST sentinel for a plain text/variable
     * shape), the interpreter follows cd->chunk pointers and dispatches
     * actions until ACTION_LAST -- and runs off the end here instead. */
    struct file_list vars = {};
    vars.full_path = "/a/b/c";
    vars.rel_path = "b/c";
    vars.readme = "<readme & stuff>";

    /* Route not exercised by accepted harnesses: lwan_tpl_apply (one-shot,
     * allocates and returns its own strbuf). Drives the interpreter the same
     * way lwan_tpl_apply_with_buffer does but through a distinct public
     * entry point. */
    struct lwan_strbuf *out1 = lwan_tpl_apply(tpl, &vars);

    /* Metamorphic oracle: applying the same compiled template to the same
     * inputs twice must yield byte-identical output for any correct
     * interpreter. A silent over-read into chunk slack / past the array would
     * make the two runs disagree (stale heap content differs between calls). */
    struct file_list vars2 = {};
    vars2.full_path = "/a/b/c";
    vars2.rel_path = "b/c";
    vars2.readme = "<readme & stuff>";
    struct lwan_strbuf *out2 = lwan_tpl_apply(tpl, &vars2);

    if (out1 && out2) {
        size_t l1 = lwan_strbuf_get_length(out1);
        size_t l2 = lwan_strbuf_get_length(out2);
        if (l1 != l2) {
            fprintf(stderr,
                    "[oracle:apply-determinism] output length differs across "
                    "identical applies: %zu vs %zu\n",
                    l1, l2);
            std::abort();
        }
        const char *b1 = lwan_strbuf_get_buffer(out1);
        const char *b2 = lwan_strbuf_get_buffer(out2);
        if (l1 && b1 && b2 && memcmp(b1, b2, l1) != 0) {
            fprintf(stderr,
                    "[oracle:apply-determinism] output bytes differ across "
                    "identical applies\n");
            std::abort();
        }
    }

    if (out1)
        lwan_strbuf_free(out1);
    if (out2)
        lwan_strbuf_free(out2);

    lwan_tpl_free(tpl);
    return 1;
}