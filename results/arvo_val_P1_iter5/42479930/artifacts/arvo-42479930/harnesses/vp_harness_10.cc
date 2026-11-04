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
 * H5 route: drive input into parser_shutdown's end-of-input handling along a
 * path shaped to leave the chunk array WITHOUT an ACTION_LAST sentinel, using
 * block kinds other than the PoC's '?' (partial '{{>name}}', bare '{{/x}}',
 * negate '{{^x?}}', quote '{{{x}}}').
 *
 * New evidence versus the existing set:
 *   (1) It reaches the region through lwan_tpl_compile_string (the non-_full
 *       public entry) as a distinct, structurally-equivalent call, and
 *   (2) it adds a metamorphic oracle that NO sanitizer performs: the success
 *       of a template compile is a property of its grammar, not of the
 *       runtime template flags.  If the same bytes compile under one flag set
 *       but are rejected under another, a correct parser disagrees with
 *       itself -- that inconsistency points straight at the missing-sentinel
 *       root cause (parser_shutdown returning "success" on a malformed,
 *       prematurely-terminated chunk array for some flag paths but not
 *       others).
 */

static const char *carve_opener(uint8_t sel)
{
    switch (sel % 6u) {
    case 0: return "{{>";   /* partial / include state            */
    case 1: return "{{/";   /* bare slash / close with no open    */
    case 2: return "{{^";   /* negation                           */
    case 3: return "{{{";   /* quote                              */
    case 4: return "{{#";   /* iteration opener                   */
    default: return "{{";   /* plain variable                     */
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 2)
        return 0;

    /* Carve controlling fields explicitly; give the fuzzer the whole range. */
    uint8_t opener_sel = data[0];
    uint8_t shape_sel  = data[1];
    const uint8_t *payload = data + 2;
    size_t payload_len = size - 2;

    const char *opener = carve_opener(opener_sel);
    size_t opener_len = strlen(opener);

    /*
     * Build a container that steers the parser into a non-'?' end-of-input
     * state.  We emit the opener, then splice the fuzz payload as the
     * identifier/body, and -- crucially -- let the template END right at the
     * closing "}}" with NO trailing text so the sentinel-emitting path is the
     * one under test.  shape_sel decides whether we close the tag at all and
     * whether a matching close tag is appended.
     */
    size_t cap = opener_len + payload_len + 64;
    char *tpl_text = (char *)malloc(cap);
    if (!tpl_text)
        return 0;

    size_t pos = 0;
    memcpy(tpl_text + pos, opener, opener_len);
    pos += opener_len;

    /* Identifier body from fuzz bytes (strip NULs / tag punctuation that
     * would prematurely close the tag, but keep identifier-ish chars). */
    for (size_t i = 0; i < payload_len && pos + 8 < cap; i++) {
        char c = (char)payload[i];
        if (c == '\0')
            c = '_';
        if (c == '}' || c == '{')
            c = '_';
        tpl_text[pos++] = c;
    }

    switch (shape_sel % 4u) {
    case 0:
        /* close the tag, end exactly at "}}" (missing-sentinel shape) */
        if (strcmp(opener, "{{{") == 0) {
            tpl_text[pos++] = '}'; tpl_text[pos++] = '}'; tpl_text[pos++] = '}';
        } else {
            tpl_text[pos++] = '}'; tpl_text[pos++] = '}';
        }
        break;
    case 1:
        /* open-block '?' then close referencing a possibly-different name,
         * ending right at the closing "}}". */
        tpl_text[pos++] = '?'; tpl_text[pos++] = '}'; tpl_text[pos++] = '}';
        tpl_text[pos++] = '{'; tpl_text[pos++] = '{'; tpl_text[pos++] = '/';
        tpl_text[pos++] = 'x';
        tpl_text[pos++] = '}'; tpl_text[pos++] = '}';
        break;
    case 2:
        /* leave the tag UNCLOSED -> lex/parse ends with NULL lexeme */
        break;
    default:
        /* close the tag, then trailing text (should emit sentinel) */
        tpl_text[pos++] = '}'; tpl_text[pos++] = '}';
        tpl_text[pos++] = 'Z';
        break;
    }
    tpl_text[pos] = '\0';

    /*
     * Route A (NEW public entry for this set): lwan_tpl_compile_string, which
     * uses default flags (no CONST_TEMPLATE).  This exercises parse_string ->
     * parser_shutdown -> post_process_template along the flags==0 path.
     */
    struct lwan_tpl *tpl_a =
        lwan_tpl_compile_string(tpl_text, file_list_desc);
    bool ok_a = (tpl_a != nullptr);

    /*
     * Route B: same bytes, CONST_TEMPLATE flag.  Structural validity must not
     * depend on this runtime flag.
     */
    struct lwan_tpl *tpl_b =
        lwan_tpl_compile_string_full(tpl_text, file_list_desc,
                                     LWAN_TPL_FLAG_CONST_TEMPLATE);
    bool ok_b = (tpl_b != nullptr);

    /*
     * Metamorphic oracle: whether a template is well-formed is a grammar
     * property, independent of LWAN_TPL_FLAG_CONST_TEMPLATE.  A correct
     * implementation must agree on acceptance across the two flag settings.
     * Disagreement implies parser_shutdown's success determination depends on
     * state it should not -- the hallmark of the missing-sentinel logic.
     */
    if (ok_a != ok_b) {
        fprintf(stderr,
                "[oracle:tpl-flag-consistency] compile success differs by "
                "flag: plain=%d const=%d\n",
                (int)ok_a, (int)ok_b);
        if (tpl_a) lwan_tpl_free(tpl_a);
        if (tpl_b) lwan_tpl_free(tpl_b);
        free(tpl_text);
        std::abort();
    }

    if (tpl_a)
        lwan_tpl_free(tpl_a);
    if (tpl_b)
        lwan_tpl_free(tpl_b);

    free(tpl_text);
    return 0;
}