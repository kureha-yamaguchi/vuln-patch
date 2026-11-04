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

/*
 * H2: negated / nested not-empty conditionals driven through the
 * NON-CONST compile path (lwan_tpl_compile_string, default flags) which no
 * accepted harness uses as its anchor driver. post_process_template's
 * unbounded forward scan for the matching END chunk (where chunk->data ==
 * prev_chunk->data) is exercised for {{^name?}} negated openers and nested
 * {{name?}}{{other?}}...{{/name}} conditionals whose END chunk's data may
 * differ or be missing. The default-flag path owns lexemes differently, so
 * the chunk flags and ownership around the same potentially-unterminated
 * array differ from the CONST_TEMPLATE path.
 *
 * We carve a one-byte "shape" selector from the first byte, then splice the
 * remaining fuzz bytes into a template fragment that forces the negated /
 * nested not-empty branches. The fuzzer owns the identifier and body text.
 */

static char *build_template(uint8_t shape, const uint8_t *body, size_t blen,
                            size_t *out_len)
{
    /* Compose a template that steers into negated/nested conditionals.
     * Keep the structure fixed; let the body (fuzzer-owned) fill the middle. */
    static const char *openers[] = {
        "{{^rel_path?}}",   /* negated not-empty */
        "{{rel_path?}}",    /* plain not-empty */
        "{{#file_list}}",   /* iteration start */
        "{{readme?}}",      /* second var not-empty */
    };
    static const char *closers[] = {
        "{{/rel_path}}",
        "{{/readme}}",
        "{{/file_list}}",
        "",                 /* deliberately missing closer */
    };

    unsigned op = shape & 0x3;
    unsigned cl = (shape >> 2) & 0x3;
    unsigned nest = (shape >> 4) & 0x1;

    const char *o = openers[op];
    const char *c = closers[cl];

    size_t cap = strlen(o) * 2 + strlen(c) * 2 + blen + 64;
    char *buf = (char *)malloc(cap);
    if (!buf)
        return NULL;

    char *p = buf;
    size_t n;

    n = strlen(o);
    memcpy(p, o, n);
    p += n;

    if (nest) {
        /* nest a second not-empty on readme inside the outer conditional */
        static const char inner_open[] = "{{readme?}}";
        n = sizeof(inner_open) - 1;
        memcpy(p, inner_open, n);
        p += n;
    }

    if (blen) {
        memcpy(p, body, blen);
        p += blen;
    }

    if (nest) {
        static const char inner_close[] = "{{/readme}}";
        n = sizeof(inner_close) - 1;
        memcpy(p, inner_close, n);
        p += n;
    }

    n = strlen(c);
    memcpy(p, c, n);
    p += n;

    *p = '\0';
    *out_len = (size_t)(p - buf);
    return buf;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 1)
        return 0;

    uint8_t shape = data[0];
    const uint8_t *body = data + 1;
    size_t blen = size - 1;

    /* Guard against pathological growth. */
    if (blen > 32768)
        blen = 32768;

    size_t tlen = 0;
    char *tpl_text = build_template(shape, body, blen, &tlen);
    if (!tpl_text)
        return 0;

    /*
     * Route 1 (NEW): non-const compile path. default flags => different
     * lexeme ownership / chunk flags around the same post_process scan.
     */
    struct lwan_tpl *tpl_default = NULL;
    try {
        tpl_default = lwan_tpl_compile_string(tpl_text, file_list_desc);
    } catch (...) {
        free(tpl_text);
        return 0;
    }

    /*
     * Route 2: const-template compile path on the SAME bytes, so we can run
     * a metamorphic oracle no sanitizer performs:
     *
     *   The two compile entry points differ only in the LWAN_TPL_FLAG_
     *   CONST_TEMPLATE flag, which governs lexeme OWNERSHIP, not grammar.
     *   A well-formed implementation must agree on whether a given template
     *   is syntactically/structurally valid regardless of ownership flags.
     *   If one path accepts the template (non-NULL) and the other rejects it
     *   (NULL), the structural validation diverged between the two flag modes
     *   -- a sign the missing-sentinel / unterminated-array shape is handled
     *   inconsistently across ownership modes.
     */
    struct lwan_tpl *tpl_const = NULL;
    try {
        tpl_const = lwan_tpl_compile_string_full(
            tpl_text, file_list_desc, LWAN_TPL_FLAG_CONST_TEMPLATE);
    } catch (...) {
        if (tpl_default)
            lwan_tpl_free(tpl_default);
        free(tpl_text);
        return 0;
    }

    bool ok_default = (tpl_default != NULL);
    bool ok_const = (tpl_const != NULL);

    if (ok_default != ok_const) {
        fprintf(stderr,
                "[oracle:compile-flag-agreement] default=%d const=%d for "
                "template of length %zu\n",
                (int)ok_default, (int)ok_const, tlen);
        if (tpl_default)
            lwan_tpl_free(tpl_default);
        if (tpl_const)
            lwan_tpl_free(tpl_const);
        free(tpl_text);
        std::abort();
    }

    /*
     * Idempotence of acceptance: recompiling the identical text through the
     * same entry point must yield the same accept/reject verdict. A verdict
     * that changes between two identical compiles would indicate shared
     * mutable state or array-shape corruption surviving across calls.
     */
    if (ok_const) {
        struct lwan_tpl *tpl_again = NULL;
        try {
            tpl_again = lwan_tpl_compile_string_full(
                tpl_text, file_list_desc, LWAN_TPL_FLAG_CONST_TEMPLATE);
        } catch (...) {
            tpl_again = NULL;
        }
        if (tpl_again == NULL) {
            fprintf(stderr,
                    "[oracle:compile-idempotence] second const compile "
                    "rejected an accepted template (len %zu)\n",
                    tlen);
            if (tpl_default)
                lwan_tpl_free(tpl_default);
            if (tpl_const)
                lwan_tpl_free(tpl_const);
            free(tpl_text);
            std::abort();
        }
        lwan_tpl_free(tpl_again);
    }

    if (tpl_default)
        lwan_tpl_free(tpl_default);
    if (tpl_const)
        lwan_tpl_free(tpl_const);
    free(tpl_text);

    return (ok_default || ok_const) ? 1 : 0;
}