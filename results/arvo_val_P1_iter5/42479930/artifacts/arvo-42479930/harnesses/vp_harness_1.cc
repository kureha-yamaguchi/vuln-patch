#include <stdint.h>
#include <stdio.h>
#include <string.h>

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
 * H2: post_process_template, negated / nested var-not-empty blocks.
 *
 * Root cause: post_process_template assumes parser->chunks is terminated by an
 * ACTION_LAST sentinel and that every opening ACTION_IF_VARIABLE_NOT_EMPTY has
 * a matching ACTION_END_IF_VARIABLE_NOT_EMPTY (with chunk->data equal) before
 * that sentinel. When the template ends exactly at a closing "}}" the parse
 * loop can break before ACTION_LAST is emitted, and the inner unbounded
 * `for (;; chunk++)` scan in the `?` branch runs off the end of the heap array.
 *
 * The `?` branch only breaks when chunk->data == prev_chunk->data, so a mismatch
 * in identifiers (closing tag naming a different var) or a negated opener
 * (`{{^x?}}`) means the match is *never* found and the scan relies entirely on
 * the sentinel. Nested `?` blocks (`{{a?}}{{b?}}{{/b}}{{/a}}`) stress the same
 * data-equality logic with extra chunks.
 *
 * The fuzzer owns every byte of the template. We seed the right dialect by
 * splicing fuzz-controlled identifier bytes into an opener/closer skeleton that
 * forces the `?` (and `^?`) branch, while leaving unstructured raw-template
 * runs so libFuzzer can also rediscover and mutate the recorded PoC shape.
 */

static bool is_ident_byte(uint8_t b)
{
    return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') ||
           (b == '_') || (b >= '0' && b <= '9');
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    static char copy[32768];

    if (size < 1)
        return 0;

    /*
     * First byte selects the harness mode:
     *   bit0: if set, build a synthesized negated/nested `?`-block template in
     *         the harness (the H2 variant); otherwise pass the fuzz bytes
     *         through verbatim (anchor on the recorded PoC dialect).
     *   bit1: when synthesizing, use the negated opener `{{^<id>?}}`.
     *   bit2: when synthesizing, nest a second `?`-block with a possibly
     *         different identifier, and intentionally mismatch the closers so
     *         the data-equality break never fires.
     */
    uint8_t mode = data[0];
    const uint8_t *payload = data + 1;
    size_t payload_len = size - 1;

    if (!(mode & 0x1)) {
        /* Anchor path: raw template bytes straight through, like the reference
         * harness. Keeps the recorded PoC a valid, un-re-encoded seed. */
        size_t n = payload_len;
        if (n > sizeof(copy) - 1)
            n = sizeof(copy) - 1;
        memcpy(copy, payload, n);
        copy[n] = '\0';

        struct lwan_tpl *tpl = lwan_tpl_compile_string_full(
            copy, file_list_desc, LWAN_TPL_FLAG_CONST_TEMPLATE);
        if (tpl)
            lwan_tpl_free(tpl);
        return 0;
    }

    /* Synthesis path: carve two fuzz-controlled identifiers from the payload. */
    char id_a[64];
    char id_b[64];
    size_t la = 0, lb = 0;
    size_t p = 0;

    /* First identifier */
    while (p < payload_len && la < sizeof(id_a) - 1 && is_ident_byte(payload[p]))
        id_a[la++] = (char)payload[p++];
    if (la == 0) {
        /* Default to a real descriptor name so post_process_template's data
         * comparison path for a *matching* close can also be exercised, but the
         * fuzzer can mutate toward mismatch. */
        memcpy(id_a, "rel_path", 8);
        la = 8;
    }
    id_a[la] = '\0';

    /* skip one separator byte if present */
    if (p < payload_len)
        p++;

    /* Second identifier */
    while (p < payload_len && lb < sizeof(id_b) - 1 && is_ident_byte(payload[p]))
        id_b[lb++] = (char)payload[p++];
    if (lb == 0) {
        memcpy(id_b, "full_path", 9);
        lb = 9;
    }
    id_b[lb] = '\0';

    bool negate = (mode & 0x2) != 0;
    bool nested = (mode & 0x4) != 0;
    bool mismatch_close = (mode & 0x8) != 0;

    /* Build the template directly into copy[] and END it exactly at a closing
     * "}}" so no trailing text forces the parser to emit ACTION_LAST. */
    char *out = copy;
    char *end = copy + sizeof(copy) - 1;
    const char *neg = negate ? "^" : "";

#define APPEND_STR(s)                                                          \
    do {                                                                       \
        const char *_s = (s);                                                  \
        while (*_s && out < end)                                               \
            *out++ = *_s++;                                                     \
    } while (0)

    if (!nested) {
        /* {{[^]<id_a>?}}{{/<close>}} ending right at the brace. */
        APPEND_STR("{{");
        APPEND_STR(neg);
        APPEND_STR(id_a);
        APPEND_STR("?}}");
        APPEND_STR("{{/");
        APPEND_STR(mismatch_close ? id_b : id_a);
        APPEND_STR("}}");
    } else {
        /* Nested blocks:
         *   {{[^]a?}}{{[^]b?}}{{/<cb>}}{{/<ca>}}
         * mismatch_close deliberately swaps the closer names so the inner
         * data-equality break in post_process_template never matches. */
        const char *ca = mismatch_close ? id_b : id_a;
        const char *cb = mismatch_close ? id_a : id_b;
        APPEND_STR("{{");
        APPEND_STR(neg);
        APPEND_STR(id_a);
        APPEND_STR("?}}");
        APPEND_STR("{{");
        APPEND_STR(neg);
        APPEND_STR(id_b);
        APPEND_STR("?}}");
        APPEND_STR("{{/");
        APPEND_STR(cb);
        APPEND_STR("}}");
        APPEND_STR("{{/");
        APPEND_STR(ca);
        APPEND_STR("}}");
    }

    /* Optionally splice remaining raw fuzz bytes BEFORE the final close so the
     * fuzzer can perturb chunk counts (affecting whether an over-read lands in
     * array slack or past the allocation) — but only if there are leftovers.
     * We keep this minimal to avoid forcing trailing text that would emit the
     * sentinel; it is inserted inside the block, not after it. */
#undef APPEND_STR

    *out = '\0';

    struct lwan_tpl *tpl = lwan_tpl_compile_string_full(
        copy, file_list_desc, LWAN_TPL_FLAG_CONST_TEMPLATE);
    if (tpl)
        lwan_tpl_free(tpl);

    return 0;
}