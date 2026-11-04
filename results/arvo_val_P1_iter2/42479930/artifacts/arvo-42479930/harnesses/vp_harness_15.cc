#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

extern "C" {
#include "lwan.h"
#include "lwan-template.h"
}

/* A deliberately DIFFERENT descriptor layout from the reference harness.
 * Different variable names and offsets exercise post_process_template's
 * chunk-pairing scan (matching prev_chunk->data against end-chunk->data)
 * over a distinct symbol table, reaching the same root cause through a
 * different public entry point (lwan_tpl_compile_string) and new state. */
struct doc_ctx {
    const char *title;
    const char *body;
    const char *rel_path;   /* shared name so the PoC's {{rel_path?}} resolves */
    const char *author;
    int count;
    struct {
        coro_function_t generator;
        const char *item;
        const char *link;
        int idx;
    } items;
};

static int doc_item_generator(struct coro *, void *)
{
    return 0;
}

#undef TPL_STRUCT
#define TPL_STRUCT struct doc_ctx
static const struct lwan_var_descriptor doc_desc[] = {
    TPL_VAR_STR_ESCAPE(title),
    TPL_VAR_STR_ESCAPE(body),
    TPL_VAR_STR_ESCAPE(rel_path),
    TPL_VAR_STR_ESCAPE(author),
    TPL_VAR_INT(count),
    TPL_VAR_SEQUENCE(items,
                     doc_item_generator,
                     ((const struct lwan_var_descriptor[]){
                         TPL_VAR_STR(items.item),
                         TPL_VAR_STR(items.link),
                         TPL_VAR_INT(items.idx),
                         TPL_VAR_SENTINEL,
                     })),
    TPL_VAR_SENTINEL,
};

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    /* Same bytes-to-API mapping as the reference harness: NUL-terminated
     * copy of the raw input, no prefix consumed, no re-encoding. */
    static char copy[32768];
    if (size > sizeof(copy) - 1)
        size = sizeof(copy) - 1;
    memcpy(copy, data, size);
    copy[size] = '\0';

    /* NEW ROUTE: public two-arg wrapper lwan_tpl_compile_string, which no
     * accepted harness calls, with a distinct descriptor table. This drives
     * the recorded PoC through parse_string -> parser_shutdown ->
     * post_process_template over different symbol-table/chunk state. */
    struct lwan_tpl *tpl = lwan_tpl_compile_string(copy, doc_desc);

    if (!tpl)
        return 0;

    /* Metamorphic oracle: recompiling the SAME source text through the SAME
     * entry point must again succeed (compilation is deterministic). A fix
     * that leaves post_process_template in an inconsistent state on certain
     * inputs could make the first compile succeed and a structurally
     * identical second compile fail. Any correct implementation agrees. */
    struct lwan_tpl *tpl2 = lwan_tpl_compile_string(copy, doc_desc);
    if (!tpl2) {
        fprintf(stderr,
                "[oracle:recompile] deterministic recompile of accepted "
                "template failed\n");
        std::abort();
    }

    lwan_tpl_free(tpl2);
    lwan_tpl_free(tpl);
    return 1;
}