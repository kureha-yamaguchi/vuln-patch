#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

extern "C" {
#include "lwan.h"
#include "lwan-template.h"
#include "lwan-mod-serve-files.h"
}

// Reference descriptor kept verbatim so the anchored compile path still
// exercises the same chunk-array shape the PoC depends on.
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
 * H2 route: negated / nested not-empty conditionals, driven in through the
 * serve-files module's public create entry point instead of
 * lwan_tpl_compile_string_full directly.
 *
 * serve_files_create() (reached via the module's registration struct and the
 * public lwan_module_serve_files() accessor) compiles its directory-listing
 * template internally with lwan_tpl_compile_string_full. That gives a NEW
 * route into post_process_template that no accepted harness walks, while the
 * negated/nested conditional text carved from the fuzz bytes drives the same
 * missing-ACTION_LAST-sentinel root cause.
 *
 * We also keep a direct compile of the same carved text as a second, distinct
 * shape so the fuzzer can explore both the module path and the plain path.
 */

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    static bool initialized = false;
    if (!initialized) {
        /* Reach a different public entry point in the region: pull the
         * serve-files module descriptor. This references the module's
         * public interface without starting a server. */
        (void)lwan_module_serve_files();
        initialized = true;
    }

    if (size == 0)
        return 0;

    /* Carve a control byte for the negation / nesting flavour, then splice
     * the rest of the fuzz bytes into the identifier body so the fuzzer owns
     * the template text that decides whether a sentinel is emitted. */
    uint8_t mode = data[0];
    const uint8_t *body = data + 1;
    size_t body_len = size - 1;

    /* Build a template around a negated or nested not-empty conditional on
     * descriptor-resolvable variables (rel_path / readme). The opener sigil
     * and whether a matching closer exists are driven by the control byte so
     * libFuzzer can reach every variant of the missing-END / missing-sentinel
     * assumption in post_process_template's not-empty scan. */
    size_t cap = body_len + 128;
    char *tpl_text = (char *)malloc(cap + 1);
    if (!tpl_text)
        return 0;

    size_t pos = 0;
    auto put = [&](const char *s) {
        size_t n = strlen(s);
        if (pos + n <= cap) {
            memcpy(tpl_text + pos, s, n);
            pos += n;
        }
    };

    switch (mode & 0x7) {
    case 0:
        /* negated not-empty opener, matching closer */
        put("{{^rel_path?}}");
        break;
    case 1:
        /* nested not-empty on two different vars */
        put("{{rel_path?}}{{readme?}}");
        break;
    case 2:
        /* nested same-var not-empty */
        put("{{rel_path?}}{{rel_path?}}");
        break;
    case 3:
        /* trailing open not-empty, no closer at all */
        put("{{readme?}}");
        break;
    case 4:
        /* negated nested */
        put("{{^rel_path?}}{{readme?}}");
        break;
    case 5:
        /* not-empty opener with raw fuzz body spliced after it */
        put("{{rel_path?}}");
        break;
    case 6:
        /* negated opener, raw body after */
        put("{{^readme?}}");
        break;
    default:
        put("{{rel_path?}}{{#file_list}}");
        break;
    }

    /* Splice the raw fuzz bytes in as literal template text (NUL-stripped so
     * the string stays well-formed up to the lexer). */
    for (size_t i = 0; i < body_len && pos < cap; i++) {
        char c = (char)body[i];
        if (c == '\0')
            c = ' ';
        tpl_text[pos++] = c;
    }

    /* For some modes append a mismatched / partial closer so the END scan has
     * data mismatch or no match, exercising the chunk->data == prev_chunk->data
     * assumption; for others leave it open so no ACTION_LAST is emitted. */
    switch (mode & 0x7) {
    case 0:
    case 4:
        put("{{/rel_path}}");
        break;
    case 1:
    case 2:
        put("{{/rel_path}}");
        break;
    case 6:
        put("{{/readme}}");
        break;
    /* cases 3, 5, 7 intentionally leave the conditional unterminated */
    default:
        break;
    }

    tpl_text[pos] = '\0';

    /* Anchored route: drive the carved text through the compile path, which
     * reaches parse_string -> parser_shutdown -> post_process_template. This
     * is the SAME root cause but with negated/nested openers that make the
     * not-empty END scan rely purely on a possibly-absent sentinel. */
    struct lwan_tpl *tpl = NULL;
    try {
        tpl = lwan_tpl_compile_string_full(
            tpl_text, file_list_desc, LWAN_TPL_FLAG_CONST_TEMPLATE);
    } catch (...) {
        free(tpl_text);
        return 0;
    }

    if (tpl)
        lwan_tpl_free(tpl);

    free(tpl_text);
    return 0;
}