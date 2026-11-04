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
 * H5 route: parser_shutdown is the only gate before post_process_template.
 * It never checks that the final emitted chunk is ACTION_LAST or that the
 * open/close kinds agree. We want to reach that gate with inputs that end
 * INSIDE a tag or just after a stray closer, so that the parser bailed out
 * mid-state yet success stays true (no LEXEME_ERROR value set).
 *
 * The first carved byte selects a "malformed-tag dialect" prefix; the rest of
 * the fuzz bytes are spliced in behind it so libFuzzer mutates the PoC into
 * each dialect. The raw PoC (prefix byte happens to be '{') still resolves to
 * a near-identity path, keeping it a valid seed.
 */
static const char *const kPrefixes[] = {
    "",                         /* 0: raw bytes, identity for the seed       */
    "{{rel_path?}}{{/rel_path}}",/* 1: PoC-shaped mismatch then trailing frag */
    "{{/rel_path}}",            /* 2: stray closer, no opener                */
    "{{rel_path?}}",            /* 3: unterminated if-not-empty before frag  */
    "{{#file_list}}",           /* 4: unterminated iter before frag          */
    "{{^rel_path?}}",           /* 5: negated unterminated section           */
    "{{rel_path",               /* 6: truncated opening tag                  */
    "{{",                       /* 7: bare tag open                          */
};
static const size_t kNumPrefixes = sizeof(kPrefixes) / sizeof(kPrefixes[0]);

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 1)
        return 0;

    /* Carve selector; give libFuzzer the full byte range (no clamp to safe). */
    uint8_t sel = data[0];
    const uint8_t *body = data + 1;
    size_t body_len = size - 1;

    const char *prefix = kPrefixes[sel % kNumPrefixes];
    size_t prefix_len = strlen(prefix);

    /* Build the template: fixed dialect prefix + fuzz payload + trailing
     * open-brace to bias toward "ends inside a tag" at EOF. */
    size_t total = prefix_len + body_len + 2;
    char *tpl_str = (char *)malloc(total + 1);
    if (!tpl_str)
        return 0;

    memcpy(tpl_str, prefix, prefix_len);
    memcpy(tpl_str + prefix_len, body, body_len);

    size_t end = prefix_len + body_len;
    /* Occasionally splice a trailing truncated tag to drive EOF-mid-tag. */
    if (sel & 0x80) {
        tpl_str[end++] = '{';
        tpl_str[end++] = '{';
    }
    tpl_str[end] = '\0';

    /* --- Route A (NEW): public lwan_tpl_compile_string entry point. --- */
    struct lwan_tpl *tpl_a =
        lwan_tpl_compile_string(tpl_str, file_list_desc);

    /* --- Route B: the _full entry with the const-template flag (anchor). --- */
    struct lwan_tpl *tpl_b =
        lwan_tpl_compile_string_full(tpl_str, file_list_desc,
                                     LWAN_TPL_FLAG_CONST_TEMPLATE);

    /*
     * Oracle: both entry points run the SAME parser / parser_shutdown gate on
     * the SAME bytes. lwan_tpl_compile_string is documented to compile with
     * LWAN_TPL_FLAG_CONST_TEMPLATE, i.e. it should agree with the _full call
     * above on whether the template is well formed. If one accepts and the
     * other rejects the identical source, the shutdown gate's success decision
     * depends on something other than the template text -- a correctness
     * violation no sanitizer flags.
     */
    bool a_ok = (tpl_a != nullptr);
    bool b_ok = (tpl_b != nullptr);
    if (a_ok != b_ok) {
        fprintf(stderr,
                "[oracle:tpl-compile-agreement] "
                "lwan_tpl_compile_string=%d vs _full=%d on identical source\n",
                (int)a_ok, (int)b_ok);
        std::abort();
    }

    if (tpl_a)
        lwan_tpl_free(tpl_a);
    if (tpl_b)
        lwan_tpl_free(tpl_b);

    free(tpl_str);
    return (a_ok || b_ok) ? 1 : 0;
}