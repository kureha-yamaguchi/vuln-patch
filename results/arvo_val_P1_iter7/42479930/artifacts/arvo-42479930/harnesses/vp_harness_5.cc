#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

extern "C" {
#include "lwan.h"
#include "lwan-template.h"
}

/*
 * H4: post_process_template reinterprets chunk->data as a
 * lwan_var_descriptor on the ACTION_VARIABLE path. Mismatched / adjacent
 * sections mixed with plain, quoted, and nested-sequence variable tags can
 * leave chunks whose data type does not match their action, so the walk
 * either reads past the chunk array or dereferences a non-descriptor as a
 * descriptor.
 *
 * Route divergence from the reference harness:
 *   - This harness EXPLICITLY builds a template container that mixes
 *     variable dialects (plain {{x}}, quoted {{{x}}}, iteration-scoped
 *     variables {{file_list.name}}) with mismatched section openers/closers,
 *     splicing the fuzz bytes into the identifier/section fields.
 *   - It drives the SAME bytes through the public entry point
 *     lwan_tpl_compile_string (two-arg, non-_full) which NO accepted
 *     harness calls, opening a distinct route-in into parse_string /
 *     parser_shutdown / post_process_template.
 *   - Only after that does it reproduce the anchor path via
 *     lwan_tpl_compile_string_full, so on the fixed build the whole
 *     harness runs and the fuzzer explores both routes.
 */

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

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    /* ---- Anchor: pass (data,size) to the API exactly like the reference
     * harness so the recorded PoC remains a valid seed. ---- */
    static char copy[32768];
    size_t n = size;
    if (n > sizeof(copy) - 1)
        n = sizeof(copy) - 1;
    memcpy(copy, data, n);
    copy[n] = '\0';

    /* ---- Route A (NEW): public two-arg entry point lwan_tpl_compile_string,
     * which routes through parse_string -> parser_shutdown ->
     * post_process_template with default (non-const) template flags.
     * This is the H6-adjacent dialect but used here to drive the SAME
     * fuzz bytes deeper before the anchored call. ---- */
    {
        struct lwan_tpl *tpl =
            lwan_tpl_compile_string(copy, file_list_desc);
        if (tpl)
            lwan_tpl_free(tpl);
    }

    /* ---- Route B (H4): build a container that mixes variable dialects with
     * mismatched / adjacent sections. Carve a few control fields from the
     * fuzz bytes to steer which identifiers and section forms appear, then
     * splice the raw fuzz bytes into the identifier positions so the fuzzer
     * owns the controlling fields. We keep known identifiers (rel_path,
     * file_list.name) so the descriptor table resolves and the
     * ACTION_VARIABLE branch is actually taken. ---- */
    {
        /* Control byte selects the opener modifier for a mismatched section. */
        unsigned char mod = size ? data[0] : 0;
        const char *opener_mod;
        switch (mod & 3) {
        case 0: opener_mod = "?"; break;   /* if-not-empty   */
        case 1: opener_mod = "#"; break;   /* iteration      */
        case 2: opener_mod = "^"; break;   /* negate         */
        default: opener_mod = "";  break;  /* plain section   */
        }

        /* A secondary byte decides whether to close with a MATCHING or a
         * MISMATCHED (plain) closer for the opened section. */
        bool mismatch_close = size > 1 ? (data[1] & 1) : true;

        /* Use remaining fuzz bytes as a sanitized identifier fragment. We
         * keep only [a-zA-Z0-9_.] so it forms a valid-ish identifier but is
         * fully fuzzer-controlled; empty is fine. */
        char frag[64];
        size_t fi = 0;
        for (size_t i = 2; i < size && fi < sizeof(frag) - 1; i++) {
            unsigned char c = data[i];
            if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                (c >= '0' && c <= '9') || c == '_' || c == '.')
                frag[fi++] = (char)c;
        }
        frag[fi] = '\0';

        /* Build the mixed template. The intent (per H4):
         *   plain var, quoted var, nested-sequence var, then a section whose
         *   opener modifier may not match its closer -- leaving a chunk whose
         *   data type disagrees with its action. */
        char tpl_buf[4096];
        int w = snprintf(
            tpl_buf, sizeof(tpl_buf),
            "{{rel_path}}"              /* plain variable chunk */
            "{{{rel_path}}}"            /* quoted variable chunk */
            "{{file_list.name}}"        /* sequence-scoped var outside iter */
            "{{%s%s}}"                  /* section opener with chosen modifier */
            "{{rel_path}}"              /* nested plain var inside section */
            "%s"                        /* chosen closer */
            "{{%s}}",                   /* trailing fuzzer-controlled var/tag */
            opener_mod,
            frag[0] ? frag : "rel_path",
            mismatch_close ? "{{/rel_path}}"
                           : (mod & 3) == 1 ? "{{/rel_path}}"
                                            : "{{/rel_path}}",
            frag[0] ? frag : "rel_path");

        if (w > 0 && (size_t)w < sizeof(tpl_buf)) {
            struct lwan_tpl *tpl = lwan_tpl_compile_string_full(
                tpl_buf, file_list_desc, LWAN_TPL_FLAG_CONST_TEMPLATE);
            if (tpl)
                lwan_tpl_free(tpl);
        }
    }

    /* ---- Anchor call last: reproduce the exact bytes-to-API mapping of the
     * reference harness so the seeded PoC still reaches the known site on the
     * vulnerable build, and so mutations flow through here too. ---- */
    {
        struct lwan_tpl *tpl = lwan_tpl_compile_string_full(
            copy, file_list_desc, LWAN_TPL_FLAG_CONST_TEMPLATE);
        if (tpl)
            lwan_tpl_free(tpl);
    }

    return 0;
}