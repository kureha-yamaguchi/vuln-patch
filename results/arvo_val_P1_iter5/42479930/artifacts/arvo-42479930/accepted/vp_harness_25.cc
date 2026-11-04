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
 * H2 — negated / nested var-not-empty blocks into post_process_template.
 *
 * Root cause: post_process_template's `?` (ACTION_IF_VARIABLE_NOT_EMPTY)
 * branch scans forward with an unbounded `for (;; chunk++)` looking for a
 * matching ACTION_END_IF_VARIABLE_NOT_EMPTY whose ->data equals the
 * opener's ->data, relying on ACTION_LAST to stop it. If the identifiers
 * do NOT match (closing tag names a different var, or a negated `^x?`
 * opener), the match is never found, so the scan depends entirely on the
 * ACTION_LAST sentinel being present. When the template ends exactly at a
 * closing `}}` the parse loop exits without emitting ACTION_LAST and the
 * scan walks off the heap-allocated chunk array.
 *
 * This harness:
 *   - builds the "negated/nested" dialect container in the harness by
 *     splicing a '^' flag and/or a second mismatched identifier around the
 *     fuzzed bytes, so the fuzzer starts inside the right branch;
 *   - drives the SAME bytes through BOTH public entry points
 *     (lwan_tpl_compile_string_full and lwan_tpl_compile_string), opening
 *     the lwan_tpl_compile_string route for this dialect, which no
 *     accepted harness exercises for H2;
 *   - adds a cross-entry metamorphic oracle: the two public compile
 *     entry points must agree on compile success/failure for the same
 *     template text (lwan_tpl_compile_string is defined to call
 *     lwan_tpl_compile_string_full, differing only in the flag argument,
 *     which must not change whether a syntactically bad template is
 *     rejected).  A disagreement means one path accepted a template the
 *     other rejected — evidence that a fix suppressed the symptom on only
 *     one entry point.
 */

static char *build_variant(const uint8_t *data, size_t size, int mode)
{
    /* Assemble a template that lands in the var-not-empty branch with a
     * deliberately mismatched / negated closer, ending at `}}` with no
     * trailing text so no ACTION_LAST is emitted. The payload bytes from
     * the fuzzer form the identifier(s). */
    static const char *ident_a = "rel_path";
    static const char *ident_b = "full_path";

    /* Copy fuzzed bytes as a raw tail so mutations drive the lexer. */
    char *tail = (char *)malloc(size + 1);
    if (!tail)
        return NULL;
    if (size)
        memcpy(tail, data, size);
    tail[size] = '\0';

    size_t cap = size + 256;
    char *out = (char *)malloc(cap);
    if (!out) {
        free(tail);
        return NULL;
    }

    switch (mode & 3) {
    case 0:
        /* Negated opener, matching-name closer: `{{^rel_path?}}{{/rel_path}}`
         * plus fuzzed payload spliced between, no trailing text. */
        snprintf(out, cap, "{{^%s?}}%s{{/%s}}", ident_a, tail, ident_a);
        break;
    case 1:
        /* Mismatched closer name: opener names A, closer names B, so the
         * ->data equality never holds and the scan runs to the (missing)
         * sentinel. */
        snprintf(out, cap, "{{%s?}}%s{{/%s}}", ident_a, tail, ident_b);
        break;
    case 2:
        /* Nested blocks ending right at `}}`. */
        snprintf(out, cap, "{{%s?}}{{%s?}}%s{{/%s}}{{/%s}}",
                 ident_a, ident_b, tail, ident_b, ident_a);
        break;
    default:
        /* Pass the fuzzed bytes through verbatim: keeps the recorded PoC
         * mapping intact so the seed still reaches the anchor directly. */
        free(out);
        return tail;
    }

    free(tail);
    return out;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 1)
        return 0;
    if (size > 32768)
        size = 32768;

    /* First byte selects which flavour of the negated/nested dialect we
     * wrap the remaining fuzz bytes in; give the fuzzer the whole range. */
    int mode = data[0];
    const uint8_t *payload = data + 1;
    size_t payload_size = size - 1;

    char *tmpl = build_variant(payload, payload_size, mode);
    if (!tmpl)
        return 0;

    /* Route A: the simpler public entry point (new route for this dialect). */
    struct lwan_tpl *tpl_a =
        lwan_tpl_compile_string(tmpl, file_list_desc);

    /* Route B: the full entry point with CONST_TEMPLATE, the anchored call. */
    struct lwan_tpl *tpl_b = lwan_tpl_compile_string_full(
        tmpl, file_list_desc, LWAN_TPL_FLAG_CONST_TEMPLATE);

    /* Cross-entry metamorphic oracle: the CONST_TEMPLATE flag governs how
     * template text is owned, not whether a malformed template parses.
     * Both entry points must agree on acceptance/rejection. */
    bool ok_a = (tpl_a != NULL);
    bool ok_b = (tpl_b != NULL);
    if (ok_a != ok_b) {
        fprintf(stderr,
                "[oracle:compile-entry-agree] lwan_tpl_compile_string=%d "
                "lwan_tpl_compile_string_full=%d disagree on same template\n",
                (int)ok_a, (int)ok_b);
        std::abort();
    }

    if (tpl_a)
        lwan_tpl_free(tpl_a);
    if (tpl_b)
        lwan_tpl_free(tpl_b);

    free(tmpl);
    return (ok_a || ok_b) ? 1 : 0;
}