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
 * H5 route: parser_shutdown / end-of-input states other than `?`.
 *
 * The root cause (post_process_template assuming an ACTION_LAST sentinel and a
 * matching close chunk) is reached whenever a state function returns NULL at
 * EOF without emitting ACTION_LAST. parser_shutdown treats NULL lexeme / empty
 * stack as success and calls post_process_template regardless.
 *
 * To open a NEW route distinct from the already-walked
 * lwan_tpl_compile_string_full driver, this harness:
 *   1. Drives the raw fuzz bytes through lwan_tpl_compile_string (the sibling
 *      public entry point no accepted harness drives as the primary path).
 *   2. Synthesises H5-shaped partial-template / slash-handler dialects
 *      (`{{>name}}`, bare `{{/x}}`, `{{x}}` at EOF) spliced from fuzz bytes so
 *      the fuzzer starts inside the partial-include / slash state, not the `?`
 *      state of the recorded PoC.
 *   3. Cross-checks the two public compile entry points for agreement (oracle).
 */

static char *carve_ident(const uint8_t *data, size_t size, char *out, size_t cap)
{
    size_t j = 0;
    for (size_t i = 0; i < size && j + 1 < cap; i++) {
        unsigned char c = data[i];
        if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
            (c >= '0' && c <= '9') || c == '_') {
            out[j++] = (char)c;
        }
    }
    if (j == 0) {
        const char *def = "rel_path";
        for (; def[j]; j++)
            out[j] = def[j];
    }
    out[j] = '\0';
    return out;
}

static struct lwan_tpl *compile_const(const char *s)
{
    return lwan_tpl_compile_string_full(s, file_list_desc,
                                        LWAN_TPL_FLAG_CONST_TEMPLATE);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    /* ---- Anchor: pass raw fuzz bytes to a sibling public entry point. ----
     * lwan_tpl_compile_string takes exactly the same bytes-to-API mapping as
     * the reference harness (NUL-terminated copy of (data,size)), so the
     * recorded PoC remains a valid seed, but routed through the entry point
     * that defaults flags to 0 rather than CONST_TEMPLATE. */
    static char copy[32768];
    size_t n = size;
    if (n > sizeof(copy) - 1)
        n = sizeof(copy) - 1;
    memcpy(copy, data, n);
    copy[n] = '\0';

    /* Primary route: lwan_tpl_compile_string (flags == 0). */
    struct lwan_tpl *tpl0 = lwan_tpl_compile_string(copy, file_list_desc);

    /* Metamorphic oracle: compiling the identical template text with the
     * CONST_TEMPLATE flag must not change whether it is accepted. The flag only
     * affects whether the parser copies the template string; it must never flip
     * parse success, since post_process_template's acceptance logic does not
     * depend on it. A disagreement means one flag path reaches/accepts a chunk
     * array the other rejects — a sibling of the sentinel assumption. */
    struct lwan_tpl *tplc = compile_const(copy);

    if ((tpl0 != nullptr) != (tplc != nullptr)) {
        fprintf(stderr,
                "[oracle:flag-accept-mismatch] flags=0 accept=%d "
                "CONST accept=%d for identical template\n",
                tpl0 != nullptr, tplc != nullptr);
        std::abort();
    }

    if (tpl0)
        lwan_tpl_free(tpl0);
    if (tplc)
        lwan_tpl_free(tplc);

    /* ---- Explore: synthesise H5 partial / slash / EOF dialects. ----
     * Build templates whose trailing state is NOT the `?` state of the PoC:
     * partial includes (`{{>name}}`), the slash handler closing a tag
     * (`{{/name}}`), and a bare variable at EOF (`{{name}}`). Each ends right
     * at `}}` so the parser can stop before emitting ACTION_LAST, exercising
     * parser_shutdown's NULL-lexeme success path for non-`?` states. The
     * identifier is carved from the fuzz bytes so mutations drive matching vs
     * mismatching descriptor names. */
    if (size >= 1) {
        char ident[256];
        carve_ident(data, size, ident, sizeof(ident));

        /* Selector byte picks which end-of-input dialect to emit; the fuzzer
         * owns it (not clamped to one safe choice). */
        unsigned sel = data[0];

        char tbuf[1024];
        int w = 0;

        switch (sel % 5) {
        case 0:
            /* partial include ending exactly at }} */
            w = snprintf(tbuf, sizeof(tbuf), "{{>%s}}", ident);
            break;
        case 1:
            /* bare slash close with no opener, at EOF */
            w = snprintf(tbuf, sizeof(tbuf), "{{/%s}}", ident);
            break;
        case 2:
            /* bare variable at EOF */
            w = snprintf(tbuf, sizeof(tbuf), "{{%s}}", ident);
            break;
        case 3:
            /* negated var-not-empty opener + mismatched close at EOF */
            w = snprintf(tbuf, sizeof(tbuf), "{{^%s?}}{{/other}}", ident);
            break;
        default:
            /* iteration opener closed with a different name, at EOF */
            w = snprintf(tbuf, sizeof(tbuf), "{{#%s}}{{/other}}", ident);
            break;
        }

        if (w > 0 && (size_t)w < sizeof(tbuf)) {
            struct lwan_tpl *a = lwan_tpl_compile_string(tbuf, file_list_desc);
            struct lwan_tpl *b = compile_const(tbuf);

            if ((a != nullptr) != (b != nullptr)) {
                fprintf(stderr,
                        "[oracle:flag-accept-mismatch-synth] flags=0 "
                        "accept=%d CONST accept=%d dialect=%u\n",
                        a != nullptr, b != nullptr, sel % 5);
                std::abort();
            }

            if (a)
                lwan_tpl_free(a);
            if (b)
                lwan_tpl_free(b);
        }
    }

    return 0;
}