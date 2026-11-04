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
 * H7 route into parse_string / parser_shutdown / post_process_template.
 *
 * New route vs. the accepted set:
 *   - compiles the SAME fuzz bytes through BOTH public entry points:
 *       lwan_tpl_compile_string_full(..., LWAN_TPL_FLAG_CONST_TEMPLATE)   (H7 anchor)
 *       lwan_tpl_compile_string(...)   (default flags, H5 option-path)
 *   - uses a DIFFERENT descriptor table shape (a minimal one with a single
 *     string var and a sequence) so symtab lookups resolve on different
 *     names than the reference harness's "rel_path"/"file_list" layout,
 *     steering the parser's chunk emission down a different path before the
 *     shutdown scan runs.
 *   - adds an oracle: for ANY correct implementation, the two compile modes
 *     must AGREE on whether the template is well-formed (both succeed or both
 *     fail). The only legitimate difference between the modes is ownership of
 *     lexeme memory, not parse validity. A disagreement means one mode walked
 *     the unterminated chunk array to a different conclusion than the other
 *     -- exactly the symptom of the missing-sentinel root cause surviving a
 *     partial fix on one path.
 */

/* A deliberately different descriptor shape from the reference harness. */
struct tpl_ctx {
    const char *name;
    const char *title;
    struct {
        coro_function_t generator;
        const char *item;
        int count;
    } items;
};

static int tpl_seq_generator(struct coro *, void *)
{
    /* Never iterates: returns 0 so the sequence is empty. Keeps apply paths
     * (if ever reached) from running user code, but we do NOT call apply. */
    return 0;
}

#undef TPL_STRUCT
#define TPL_STRUCT struct tpl_ctx
static const struct lwan_var_descriptor tpl_desc[] = {
    TPL_VAR_STR_ESCAPE(name),
    TPL_VAR_STR_ESCAPE(title),
    TPL_VAR_SEQUENCE(items,
                     tpl_seq_generator,
                     ((const struct lwan_var_descriptor[]){
                         TPL_VAR_STR(items.item),
                         TPL_VAR_INT(items.count),
                         TPL_VAR_SENTINEL,
                     })),
    TPL_VAR_SENTINEL,
};

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    /* Same bytes-to-API mapping as the reference harness: NUL-terminated
     * copy of the raw fuzz bytes, no re-encoding, no length prefix. */
    static char copy[32768];

    if (size >= sizeof(copy))
        size = sizeof(copy) - 1;
    memcpy(copy, data, size);
    copy[size] = '\0';

    struct lwan_tpl *tpl_const = NULL;
    struct lwan_tpl *tpl_default = NULL;

    /* Route A: the anchored const-template compile (H7 reaches parse_string
     * -> parser_shutdown -> post_process_template). */
    try {
        tpl_const = lwan_tpl_compile_string_full(
            copy, tpl_desc, LWAN_TPL_FLAG_CONST_TEMPLATE);
    } catch (...) {
        return 0;
    }

    /* Refill the buffer in case the const path mutated it in place. */
    memcpy(copy, data, size);
    copy[size] = '\0';

    /* Route B: the default-flags public wrapper -- a different option set
     * into the same region (H5). */
    try {
        tpl_default = lwan_tpl_compile_string(copy, tpl_desc);
    } catch (...) {
        if (tpl_const)
            lwan_tpl_free(tpl_const);
        return 0;
    }

    /* Oracle: both public compile entry points must agree on parse validity
     * for the identical template text. The flag only governs lexeme memory
     * ownership, not grammar acceptance, so a mismatch indicates one path
     * walked an unterminated/ill-formed chunk array to a different verdict. */
    bool const_ok = (tpl_const != NULL);
    bool default_ok = (tpl_default != NULL);
    if (const_ok != default_ok) {
        fprintf(stderr,
                "[oracle:compile-mode-agreement] const=%d default=%d for "
                "template of %zu bytes\n",
                (int)const_ok, (int)default_ok, size);
        if (tpl_const)
            lwan_tpl_free(tpl_const);
        if (tpl_default)
            lwan_tpl_free(tpl_default);
        std::abort();
    }

    if (tpl_const)
        lwan_tpl_free(tpl_const);
    if (tpl_default)
        lwan_tpl_free(tpl_default);

    return (const_ok || default_ok) ? 1 : 0;
}