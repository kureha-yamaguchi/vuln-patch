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

// Terminating-state suffixes that drive parse_string through different
// parser exit states feeding parser_shutdown an array that may lack
// ACTION_LAST (H3). The fuzzer mutates the body; we pin the tail dialect.
static const char *kTails[] = {
    "",            // whatever the body already ends with (anchors the PoC)
    "{{/rel_path}}",   // lone closer -> stack/symtab state at EOF
    "{{!comment}}",    // comment terminator
    "{{>partial}}",    // partial include terminator
    "{{",              // lone open brace at EOF
    "}}",              // lone close brace at EOF
    "{{{rel_path}}}",  // escaped/triple-brace variable at EOF
    "{{#file_list}}",  // unterminated iteration opener at EOF
    "{{^rel_path}}",   // unterminated negation opener at EOF
};

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 1)
        return 0;

    // Carve a selector for which terminating-state tail to append. Give the
    // fuzzer the whole range so it can walk through every dialect variant.
    unsigned sel = data[0] % (sizeof(kTails) / sizeof(kTails[0]));
    const char *tail = kTails[sel];

    const uint8_t *body = data + 1;
    size_t body_len = size - 1;

    size_t tail_len = strlen(tail);

    // Cap body so total stays bounded and fast.
    if (body_len > 32000)
        body_len = 32000;

    size_t total = body_len + tail_len;
    char *buf = (char *)malloc(total + 1);
    if (!buf)
        return 0;

    memcpy(buf, body, body_len);
    memcpy(buf + body_len, tail, tail_len);
    buf[total] = '\0';

    struct lwan_tpl *tpl = nullptr;

    // NEW ROUTE: lwan_tpl_compile_string (default flags, NOT CONST_TEMPLATE).
    // This is a distinct public entry into parse_string/parser_shutdown/
    // post_process_template that no accepted harness calls. The non-const
    // flag path owns lexeme values differently, changing chunk flags and
    // free behaviour around the same potentially-unterminated chunk array.
    tpl = lwan_tpl_compile_string(buf, file_list_desc);
    if (tpl)
        lwan_tpl_free(tpl);

    // Also drive the same crafted text through the const-template path so a
    // later divergence between the two ownership modes still exercises both;
    // the fuzzer explores from whichever reaches the region first.
    struct lwan_tpl *tpl2 =
        lwan_tpl_compile_string_full(buf, file_list_desc,
                                     LWAN_TPL_FLAG_CONST_TEMPLATE);
    if (tpl2)
        lwan_tpl_free(tpl2);

    free(buf);

    return (tpl || tpl2) ? 1 : 0;
}