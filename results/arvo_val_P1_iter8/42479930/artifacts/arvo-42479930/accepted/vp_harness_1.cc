#include <stdint.h>
#include <stdio.h>
#include <string.h>

extern "C" {
#include "lwan.h"
#include "lwan-template.h"
}

/* Mirror the reference harness's descriptor so symtab lookups succeed for
 * rel_path / readme and the sequence file_list. The fuzzer owns the template
 * text; we only ensure at least two string vars exist so nested / negated
 * not-empty conditionals (H2) actually emit chunks and reach the unbounded
 * scan in post_process_template. */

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

static int directory_list_generator(struct coro *, void *)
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
 * H2: negated / nested not-empty conditionals.
 *
 * The recorded PoC was the bare template text itself. We keep that exact
 * bytes-to-API mapping (fuzz bytes -> NUL-terminated template string) so the
 * seed stays valid. To steer the fuzzer toward the negated/nested variant we
 * splice the fuzz payload into a container that already opens a not-empty or
 * negated not-empty conditional, leaving the fuzzer free to break the matching
 * end chunk / sentinel in many ways.
 *
 * The first carved byte selects which wrapper shape to use; the rest of the
 * bytes become the inner/outer template text. One of the shapes is the
 * identity (raw fuzz text) so the exact PoC can still be reproduced and
 * mutated directly.
 */

static char copy[32768];

static void compile_once(const char *s, enum lwan_tpl_flag flags)
{
    struct lwan_tpl *tpl = lwan_tpl_compile_string_full(s, file_list_desc, flags);
    if (tpl)
        lwan_tpl_free(tpl);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size == 0)
        return 0;

    /* First byte selects container shape; remainder is payload text. */
    uint8_t sel = data[0];
    const uint8_t *payload = data + 1;
    size_t plen = size - 1;

    /* Build the template string in `copy`, prefixing a container that opens a
     * (possibly negated / nested) not-empty conditional, then splicing in the
     * fuzz payload, then optionally a closer. The fuzzer gets the whole range
     * of payload bytes: it decides whether the closer matches, whether the
     * sentinel is ever reached, etc. We deliberately do NOT normalise or
     * balance the braces. */

    size_t off = 0;
    const char *prefix = "";
    const char *suffix = "";

    switch (sel % 6) {
    case 0:
        /* Identity: raw fuzz text == original PoC mapping. */
        prefix = "";
        suffix = "";
        break;
    case 1:
        /* Negated not-empty opener; payload is the body, closer omitted so
         * the fuzzer can supply (or fail to supply) a matching end chunk. */
        prefix = "{{^rel_path?}}";
        suffix = "";
        break;
    case 2:
        /* Nested not-empty conditionals on two different string vars. */
        prefix = "{{rel_path?}}{{readme?}}";
        suffix = "";
        break;
    case 3:
        /* Negated outer wrapping a plain not-empty, with a closer that may or
         * may not match depending on fuzz payload. */
        prefix = "{{^readme?}}{{rel_path?}}";
        suffix = "{{/rel_path}}";
        break;
    case 4:
        /* Trailing open not-empty (no closer at all). */
        prefix = "{{rel_path?}}";
        suffix = "";
        break;
    case 5:
        /* Nested on the same variable, data-matching edge for the
         * chunk->data == prev_chunk->data test. */
        prefix = "{{rel_path?}}{{rel_path?}}";
        suffix = "{{/rel_path}}";
        break;
    }

    size_t plen_cap = plen;
    size_t prefix_len = strlen(prefix);
    size_t suffix_len = strlen(suffix);
    size_t budget = sizeof(copy) - 1;

    if (prefix_len > budget)
        return 0;
    memcpy(copy + off, prefix, prefix_len);
    off += prefix_len;

    if (off + plen_cap > budget - suffix_len) {
        if (budget < off + suffix_len)
            return 0;
        plen_cap = budget - suffix_len - off;
    }
    memcpy(copy + off, payload, plen_cap);
    off += plen_cap;

    memcpy(copy + off, suffix, suffix_len);
    off += suffix_len;

    copy[off] = '\0';

    try {
        /* Primary route: const-template flag path (matches reference harness
         * and PoC). */
        compile_once(copy, LWAN_TPL_FLAG_CONST_TEMPLATE);
    } catch (...) {
        return 0;
    }

    return 0;
}