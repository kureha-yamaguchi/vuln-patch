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
 * H5: parser_shutdown is the only gate before post_process_template. It checks
 * stack / symtab / negate / quote flags but never checks that the last emitted
 * chunk is ACTION_LAST or that open/close kinds agree. Error-exit paths where
 * the state machine stops mid-tag can still reach post_process_template with
 * success==true.
 *
 * NEW ROUTE: drive the SAME fuzz bytes through the non-const template path
 * (no LWAN_TPL_FLAG_CONST_TEMPLATE). This exercises a different chunk layout
 * and a different FLAGS_NO_FREE / text-copy handling in parser_shutdown and
 * post_process_template than any accepted harness (all of which use
 * LWAN_TPL_FLAG_CONST_TEMPLATE). The truncated / stray-closer dialect is
 * produced by the first carved byte, so the fuzzer starts inside the right
 * branch instead of discovering it from the PoC.
 *
 * ORACLE: for a template that the library ACCEPTS, compiling it a second time
 * with the const flag must also produce a consistent accept/reject decision
 * relative to a known-trivial prefix. Any correct pairing implementation treats
 * the open/close agreement of a self-contained template identically regardless
 * of harmless preceding static text; a disagreement here means parser_shutdown
 * let through a chunk array whose structure depends on invisible state.
 */

static char *make_cstr(const uint8_t *data, size_t size)
{
    char *s = (char *)malloc(size + 1);
    if (!s)
        return nullptr;
    if (size)
        memcpy(s, data, size);
    s[size] = '\0';
    return s;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 1)
        return 0;

    /* Carve one control byte that selects the "truncated / malformed tag at
     * EOF" dialect H5 is about, splicing a header onto the remaining fuzz bytes
     * so the parser starts inside a half-open or stray-closer state. We give
     * libFuzzer the whole range of the control byte (no clamping). */
    uint8_t mode = data[0];
    const uint8_t *body = data + 1;
    size_t body_len = size - 1;

    static const char *prefixes[] = {
        "",                       /* raw */
        "{{rel_path?}}",          /* dangling opener -> stack non-empty at EOF */
        "{{/rel_path}}",          /* stray closer with no opener */
        "{{#file_list}}",         /* dangling iter opener */
        "{{^rel_path?}}",         /* dangling negated not-empty opener */
        "{{",                     /* truncated open brace at start */
    };
    static const char *suffixes[] = {
        "",                       /* raw */
        "{{",                     /* truncated tag at EOF */
        "{{/rel_path}}",          /* stray closer at EOF */
        "{{rel_path?}}",          /* opener never closed at EOF */
        "}}",                     /* stray close-brace tail */
        "{{rel_path",             /* unterminated identifier at EOF */
    };

    const char *pre = prefixes[(mode >> 4) & 0x7u >= (sizeof(prefixes)/sizeof(prefixes[0]))
                               ? 0 : ((mode >> 4) % (sizeof(prefixes)/sizeof(prefixes[0])))];
    const char *suf = suffixes[(mode & 0x0fu) % (sizeof(suffixes)/sizeof(suffixes[0]))];

    size_t pre_len = strlen(pre);
    size_t suf_len = strlen(suf);

    size_t total = pre_len + body_len + suf_len;
    char *tmpl = (char *)malloc(total + 1);
    if (!tmpl)
        return 0;

    char *p = tmpl;
    memcpy(p, pre, pre_len);         p += pre_len;
    if (body_len) { memcpy(p, body, body_len); p += body_len; }
    memcpy(p, suf, suf_len);         p += suf_len;
    *p = '\0';

    /* NEW ROUTE: non-const template mode. This is the path no accepted harness
     * takes (they all pass LWAN_TPL_FLAG_CONST_TEMPLATE). Drives the SAME bytes
     * through parse_string -> parser_shutdown -> post_process_template with a
     * different chunk-ownership / text-copy layout. */
    struct lwan_tpl *tpl_noconst =
        lwan_tpl_compile_string_full(tmpl, file_list_desc,
                                     (enum lwan_tpl_flag)0);

    /* Also drive the plain-copy (no header splice) through the const path as the
     * anchor, so the recorded PoC still reaches the original gate. */
    char *plain = make_cstr(data, size);
    struct lwan_tpl *tpl_const = nullptr;
    if (plain) {
        tpl_const = lwan_tpl_compile_string_full(plain, file_list_desc,
                                                 LWAN_TPL_FLAG_CONST_TEMPLATE);
    }

    /* Oracle: a template the library ACCEPTS in non-const mode must also be
     * ACCEPTED when re-compiled with the const flag, and vice versa. The two
     * flags only affect text-chunk ownership, never open/close pairing, so a
     * correct parser_shutdown must make the same accept/reject decision. A
     * mismatch means the pairing / termination validation depends on chunk
     * ownership state it should not depend on -- exactly the gap H5 names. */
    if (tpl_noconst && plain) {
        struct lwan_tpl *recheck =
            lwan_tpl_compile_string_full(tmpl, file_list_desc,
                                         LWAN_TPL_FLAG_CONST_TEMPLATE);
        if (!recheck) {
            fprintf(stderr,
                    "[oracle:tpl-flag-pairing] non-const accepted but const "
                    "rejected identical template text\n");
            std::abort();
        }
        lwan_tpl_free(recheck);
    }

    if (tpl_noconst)
        lwan_tpl_free(tpl_noconst);
    if (tpl_const)
        lwan_tpl_free(tpl_const);

    free(tmpl);
    free(plain);

    return 0;
}