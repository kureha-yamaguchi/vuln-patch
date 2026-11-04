#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

extern "C" {
#include "lwan.h"
#include "lwan-template.h"
}

/* Reference-harness var descriptor table (keeps PoC valid). */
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

extern "C" int directory_list_generator(struct coro *, void *)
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

/*
 * A SECOND, DIFFERENT descriptor table. The root cause (H5) is about the
 * parser's end-of-input / partial-template states calling parser_shutdown ->
 * post_process_template without an ACTION_LAST sentinel. Whether chunk->data
 * matches prev_chunk->data (controlling the `?` branch scan) depends on which
 * identifiers resolve in the descriptor table. Compiling the SAME bytes against
 * a differently-shaped table drives parser_shutdown through a different symbol
 * resolution / stack-unwind path for the same unterminated-chunk-array state.
 */
struct alt_struct {
    const char *rel_path;
    const char *other;
    struct {
        coro_function_t generator;
        const char *name;
        int size;
    } seq;
};

#undef TPL_STRUCT
#define TPL_STRUCT struct alt_struct
static const struct lwan_var_descriptor alt_desc[] = {
    TPL_VAR_STR(rel_path),
    TPL_VAR_STR_ESCAPE(other),
    TPL_VAR_SEQUENCE(seq,
                     directory_list_generator,
                     ((const struct lwan_var_descriptor[]){
                         TPL_VAR_STR(seq.name),
                         TPL_VAR_INT(seq.size),
                         TPL_VAR_SENTINEL,
                     })),
    TPL_VAR_SENTINEL,
};

/* Empty descriptor table: no identifier ever resolves, so the `?`/iter
 * matching scans in post_process_template rely purely on ACTION_LAST. */
static const struct lwan_var_descriptor empty_desc[] = {
    TPL_VAR_SENTINEL,
};

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    /* Keep the reference harness's byte-to-API mapping EXACTLY so the recorded
     * PoC remains a valid crashing seed. */
    static char copy[32768];
    size_t n = size;
    if (n > sizeof(copy) - 1)
        n = sizeof(copy) - 1;
    memcpy(copy, data, n);
    copy[n] = '\0';

    /*
     * NEW ROUTE, driven BEFORE the anchored reference call so that on the FIXED
     * build (where the known crash is gone) the fuzzer explores these paths.
     *
     * H5 concerns parser_shutdown handling end-of-input states where no
     * ACTION_LAST was emitted. The partial/include dialect ("{{>name}}") and
     * the bare slash handler ("{{/x}}") reach parser_shutdown through state
     * functions distinct from the PoC's `?` branch. We force the parser into
     * those dialects by prefixing the fuzz bytes with fixed header tokens, so
     * the fuzzer starts inside the right branch instead of discovering it.
     *
     * Field split: byte[0] selects the dialect wrapper; the remainder is the
     * payload spliced into the identifier/body position. The fuzzer owns the
     * whole range of that selector.
     */
    if (n >= 1) {
        unsigned char sel = (unsigned char)copy[0];
        const char *body = copy + 1; /* NUL-terminated remainder */

        char wrapped[32768];
        int wl = -1;

        switch (sel & 0x07) {
        case 0:
            /* partial/include state ending without sentinel */
            wl = snprintf(wrapped, sizeof(wrapped), "{{>%s", body);
            break;
        case 1:
            /* bare slash handler at EOF */
            wl = snprintf(wrapped, sizeof(wrapped), "{{/%s", body);
            break;
        case 2:
            /* iteration opener left unclosed at EOF (H1-adjacent, via shutdown) */
            wl = snprintf(wrapped, sizeof(wrapped), "{{#%s}}", body);
            break;
        case 3:
            /* negated var-not-empty block, closing tag, no trailing text (H2) */
            wl = snprintf(wrapped, sizeof(wrapped), "{{^%s?}}{{/%s}}", body, body);
            break;
        case 4:
            /* quote dialect unterminated (H4) */
            wl = snprintf(wrapped, sizeof(wrapped), "{{{%s", body);
            break;
        default:
            wl = -1; /* no wrapper this time; fall through to raw payload below */
            break;
        }

        if (wl > 0 && (size_t)wl < sizeof(wrapped)) {
            /* Drive the wrapped dialect through the empty + alt descriptor
             * tables: distinct symbol-resolution paths into parser_shutdown. */
            struct lwan_tpl *t1 =
                lwan_tpl_compile_string_full(wrapped, empty_desc, 0);
            if (t1)
                lwan_tpl_free(t1);

            struct lwan_tpl *t2 = lwan_tpl_compile_string_full(
                wrapped, alt_desc, LWAN_TPL_FLAG_CONST_TEMPLATE);
            if (t2)
                lwan_tpl_free(t2);
        }

        /* Also feed the raw remainder through the alt table with flags 0,
         * exercising the non-CONST partial-template shutdown path. */
        struct lwan_tpl *t3 = lwan_tpl_compile_string_full(body, alt_desc, 0);

        /* ---- idempotence oracle (no sanitizer performs this) ----
         * Compiling the same input twice must agree on success/failure. A fix
         * that non-deterministically bails (e.g. depending on allocator slack
         * from the over-read) would be caught here. */
        struct lwan_tpl *t4 = lwan_tpl_compile_string_full(body, alt_desc, 0);
        if ((t3 == nullptr) != (t4 == nullptr)) {
            fprintf(stderr,
                    "[oracle:compile-idempotence] same input gave different "
                    "compile outcomes\n");
            if (t3) lwan_tpl_free(t3);
            if (t4) lwan_tpl_free(t4);
            std::abort();
        }
        if (t3) lwan_tpl_free(t3);
        if (t4) lwan_tpl_free(t4);
    }

    /*
     * ANCHOR: identical byte-to-API mapping as the reference harness, so the
     * recorded PoC still reaches the original site. Placed last so the new
     * routes above run first on the fixed build.
     */
    struct lwan_tpl *tpl = lwan_tpl_compile_string_full(
        copy, file_list_desc, LWAN_TPL_FLAG_CONST_TEMPLATE);
    if (tpl)
        lwan_tpl_free(tpl);

    return tpl ? 1 : 0;
}