#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

extern "C" {
#include "lwan.h"
#include "lwan-template.h"
}

/* A deliberately different descriptor shape than the reference harness:
 * mix of non-escaped strings, an int, and a nested sequence. This drives
 * post_process_template's chunk-matching / forward-scan logic over a
 * differently laid-out chunk array than file_list_desc does, exercising
 * the same root-cause region (ACTION_START_ITER / ACTION_IF_VARIABLE_NOT_EMPTY
 * forward scan for matching end chunk) along a distinct path. */
struct alt_ctx {
    const char *rel_path;
    const char *full_path;
    const char *name;
    int count;
    struct {
        coro_function_t generator;
        const char *item;
        int idx;
    } items;
};

static int alt_generator(struct coro *, void *)
{
    return 0;
}

#undef TPL_STRUCT
#define TPL_STRUCT struct alt_ctx
static const struct lwan_var_descriptor alt_desc[] = {
    TPL_VAR_STR(rel_path),
    TPL_VAR_STR(full_path),
    TPL_VAR_STR(name),
    TPL_VAR_INT(count),
    TPL_VAR_SEQUENCE(items,
                     alt_generator,
                     ((const struct lwan_var_descriptor[]){
                         TPL_VAR_STR(items.item),
                         TPL_VAR_INT(items.idx),
                         TPL_VAR_SENTINEL,
                     })),
    TPL_VAR_SENTINEL,
};

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    /* Same bytes-to-API mapping as the reference harness: the (data,size)
     * buffer becomes a NUL-terminated template string, no re-encoding. */
    if (size == 0)
        return 0;

    char *copy = (char *)malloc(size + 1);
    if (!copy)
        return 0;
    memcpy(copy, data, size);
    copy[size] = '\0';

    /* Route 1: drive the same input through lwan_tpl_compile_string (the
     * simpler public entry point), which reaches parse_string ->
     * parser_shutdown -> post_process_template with the alternate
     * descriptor shape. This is the primary new route into the region. */
    struct lwan_tpl *tpl = lwan_tpl_compile_string(copy, alt_desc);

    if (tpl) {
        /* Drive the compiled program: exercises the post-processed chunk
         * array (the IF/ITER chunks that post_process_template rewrote)
         * through apply, a path the accepted set does not combine with
         * this entry point / descriptor. */
        struct alt_ctx ctx;
        memset(&ctx, 0, sizeof(ctx));
        ctx.rel_path = "r";
        ctx.full_path = "f";
        ctx.name = "n";
        ctx.count = 0;
        ctx.items.generator = alt_generator;
        ctx.items.item = "i";
        ctx.items.idx = 0;

        struct lwan_strbuf *out = lwan_tpl_apply(tpl, &ctx);
        if (out)
            lwan_strbuf_free(out);

        lwan_tpl_free(tpl);
    }

    /* Route 2: re-drive the same bytes through the full entry point with a
     * different flag (non-const template), so the compile path copies the
     * string and the chunk array is built under a different ownership/flags
     * regime while reaching the same forward-scan logic. */
    struct lwan_tpl *tpl2 =
        lwan_tpl_compile_string_full(copy, alt_desc, (enum lwan_tpl_flag)0);
    if (tpl2)
        lwan_tpl_free(tpl2);

    free(copy);
    return 0;
}