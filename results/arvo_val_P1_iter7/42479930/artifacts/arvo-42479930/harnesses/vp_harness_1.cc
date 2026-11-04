#include <stdint.h>
#include <stdio.h>
#include <string.h>

extern "C" {
#include "lwan.h"
#include "lwan-template.h"
}

#include <stdlib.h>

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

/* Negated if-not-empty openers (H2). */
static const char *const kOpeners[] = {
    "{{^rel_path?}}",
    "{{^full_path?}}",
    "{{^readme?}}",
    "{{^rel_path?}}{{^rel_path?}}",
    "{{^rel_path?}}{{rel_path?}}",
    "{{rel_path?}}{{^rel_path?}}",
    "{{^rel_path?}}{{#file_list}}",
    "{{#file_list}}{{^rel_path?}}",
};

/* Closer forms: matching, mismatched modifier, wrong name, truncated, none. */
static const char *const kClosers[] = {
    "{{/rel_path}}",
    "{{/rel_path?}}",
    "{{/^rel_path?}}",
    "{{/full_path}}",
    "{{/",
    "",
    "{{/rel_path}}{{/rel_path}}",
    "{{/rel_path?}}{{/rel_path}}",
    "{{/file_list}}{{/rel_path?}}",
    "{{/rel_path?}}{{/file_list}}",
    "{{/rel_path}}{{/file_list}}",
    "{{/readme?}}",
    "{{/rel_path",
    "{{/rel_path?}}{{^rel_path?}}",
    "{{/rel_path?}}{{/rel_path?}}",
    "{{/rel_path}}{{rel_path}}",
};

static void compile_and_free(const char *s, enum lwan_tpl_flag flags)
{
    struct lwan_tpl *tpl = lwan_tpl_compile_string_full(s, file_list_desc, flags);
    if (tpl)
        lwan_tpl_free(tpl);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    static char copy[32768];
    struct lwan_tpl *tpl;

    /* 1) Anchor: identical bytes-to-API mapping as the reference harness. */
    size_t n = size;
    if (n >= sizeof(copy))
        n = sizeof(copy) - 1;
    memcpy(copy, data, n);
    copy[n] = '\0';

    tpl = lwan_tpl_compile_string_full(copy, file_list_desc,
                                       LWAN_TPL_FLAG_CONST_TEMPLATE);
    if (tpl)
        lwan_tpl_free(tpl);

    /* Same text through the non-const and public convenience entry points. */
    compile_and_free(copy, (enum lwan_tpl_flag)0);
    {
        struct lwan_tpl *t2 = lwan_tpl_compile_string(copy, file_list_desc);
        if (t2)
            lwan_tpl_free(t2);
    }

    /* 2) H2 variant: wrap fuzz bytes in a negated if-not-empty section with
     * a fuzzer-chosen closer form. */
    if (size == 0)
        return 0;

    uint32_t h = 2166136261u;
    for (size_t i = 0; i < size && i < 64; i++)
        h = (h ^ data[i]) * 16777619u;
    h ^= (uint32_t)size;

    const char *opener = kOpeners[h % (sizeof(kOpeners) / sizeof(kOpeners[0]))];
    const char *closer =
        kClosers[(h >> 8) % (sizeof(kClosers) / sizeof(kClosers[0]))];
    bool body_inside = ((h >> 16) & 1) != 0;

    size_t body = size > 4096 ? 4096 : size;
    size_t olen = strlen(opener), clen = strlen(closer);
    char *buf = (char *)malloc(olen + body + clen + 1);
    if (!buf)
        return 0;

    size_t off = 0;
    if (body_inside) {
        memcpy(buf + off, opener, olen); off += olen;
        memcpy(buf + off, data, body); off += body;
        memcpy(buf + off, closer, clen); off += clen;
    } else {
        /* Fuzz bytes after the closer: lets mutations append extra tags at EOF. */
        memcpy(buf + off, opener, olen); off += olen;
        memcpy(buf + off, closer, clen); off += clen;
        memcpy(buf + off, data, body); off += body;
    }
    buf[off] = '\0';

    compile_and_free(buf, LWAN_TPL_FLAG_CONST_TEMPLATE);
    compile_and_free(buf, (enum lwan_tpl_flag)0);

    free(buf);
    return 0;
}