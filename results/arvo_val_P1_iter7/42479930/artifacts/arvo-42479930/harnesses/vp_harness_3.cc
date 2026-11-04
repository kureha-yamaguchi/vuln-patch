#include <stdint.h>
#include <stdio.h>
#include <string.h>

extern "C" {
#include "lwan.h"
#include "lwan-template.h"
}

#include <cstddef>
#include <cstdlib>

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

/* Never invoked: this harness never renders, it only compiles. */
static int h3_directory_list_generator(struct coro *, void *)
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
                     h3_directory_list_generator,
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

/* H3: well-formed but empty / adjacent sections, placed at EOF (or BOF). */
static const char *const k_sections[] = {
    "{{rel_path?}}{{/rel_path?}}",
    "{{#file_list}}{{/file_list}}",
    "{{rel_path?}}{{#file_list}}{{/file_list}}{{/rel_path?}}",
    "{{#file_list}}{{/file_list}}{{rel_path?}}{{/rel_path?}}",
    "{{rel_path?}}{{/rel_path?}}{{#file_list}}{{/file_list}}",
    "{{^rel_path?}}{{/rel_path?}}",
    "{{#file_list}}{{file_list.name}}{{/file_list}}{{rel_path?}}{{/rel_path?}}",
    "{{#file_list}}{{#file_list}}{{/file_list}}{{/file_list}}",
};
static const size_t k_nsections = sizeof(k_sections) / sizeof(k_sections[0]);

/* Compile only; return whether it succeeded. Never renders. */
static bool compile_ok(const char *s, enum lwan_tpl_flag flags)
{
    struct lwan_tpl *tpl = lwan_tpl_compile_string_full(s, file_list_desc, flags);
    if (!tpl)
        return false;
    lwan_tpl_free(tpl);
    return true;
}

/* Oracle: whether a template compiles must not depend on the const flag. */
static void check_flag_consistency(const char *s, const char *what)
{
    bool a = compile_ok(s, LWAN_TPL_FLAG_CONST_TEMPLATE);
    bool b = compile_ok(s, (enum lwan_tpl_flag)0);
    if (a != b) {
        fprintf(stderr,
                "[oracle:tpl-flag-consistency] %s: const=%d nonconst=%d\n",
                what, (int)a, (int)b);
        std::abort();
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    static char copy[32768];
    static char spliced[32768 + 256];

    if (size >= sizeof(copy))
        size = sizeof(copy) - 1;
    memcpy(copy, data, size);
    copy[size] = '\0';

    /* Anchor: same bytes-to-API mapping as the reference harness. */
    struct lwan_tpl *tpl = lwan_tpl_compile_string_full(
        copy, file_list_desc, LWAN_TPL_FLAG_CONST_TEMPLATE);
    if (tpl)
        lwan_tpl_free(tpl);

    /* Same text through the non-const mode; success must agree. */
    check_flag_consistency(copy, "raw");

    /* Pick the adjacent-empty-section container from the fuzz bytes. */
    unsigned sel = 0;
    for (size_t i = 0; i < size && i < 8; i++)
        sel = sel * 31u + data[i];
    sel ^= (unsigned)size;
    const char *sec = k_sections[sel % k_nsections];
    size_t seclen = strlen(sec);

    /* Variant A: fuzz text, then adjacent empty sections right at EOF. */
    size_t n = 0;
    memcpy(spliced, copy, size);
    n = size;
    spliced[n++] = '\n';
    memcpy(spliced + n, sec, seclen);
    n += seclen;
    spliced[n] = '\0';
    check_flag_consistency(spliced, "text+sections@EOF");

    /* Variant B: adjacent empty sections first, fuzz text after. */
    n = 0;
    memcpy(spliced, sec, seclen);
    n = seclen;
    memcpy(spliced + n, copy, size);
    n += size;
    spliced[n] = '\0';
    check_flag_consistency(spliced, "sections+text");

    /* Variant C: fuzz text wedged inside the selected section pair's
       neighbour: sections, text, sections (EOF again). */
    const char *sec2 = k_sections[(sel / 7u) % k_nsections];
    size_t sec2len = strlen(sec2);
    if (seclen + size + sec2len + 1 < sizeof(spliced)) {
        n = 0;
        memcpy(spliced, sec, seclen);
        n = seclen;
        memcpy(spliced + n, copy, size);
        n += size;
        memcpy(spliced + n, sec2, sec2len);
        n += sec2len;
        spliced[n] = '\0';
        check_flag_consistency(spliced, "sections+text+sections");
    }

    return 0;
}