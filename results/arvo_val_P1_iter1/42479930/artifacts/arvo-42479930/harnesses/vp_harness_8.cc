#include <stdint.h>
#include <stdio.h>
#include <string.h>

extern "C" {
#include "lwan.h"
#include "lwan-template.h"
}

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
 * ROOT CAUSE being probed:
 *
 * post_process_template() walks the chunk array with LWAN_ARRAY_FOREACH and,
 * when it hits ACTION_IF_VARIABLE_NOT_EMPTY or ACTION_START_ITER, scans
 * FORWARD from that chunk looking for the matching END chunk, stopping only
 * on ACTION_LAST as a guard. The assumption is that a well-formed chunk
 * stream contains a matching END and a trailing ACTION_LAST within the
 * allocated array. The recorded PoC "{{rel_path?}}{{/rel_path}}" produces a
 * chunk stream where that forward scan reads a struct chunk one element past
 * the end of the heap-allocated array (the READ of size 4 is chunk->action),
 * because the matched/unbalanced sections leave an index relationship the
 * scan never satisfies before stepping off the end.
 *
 * SIBLINGS: any other template whose "if-not-empty" / iteration section
 * nesting defeats the forward-scan termination logic the same way -- unmatched
 * open sections, matched-but-reordered sections, deeply nested sections, and
 * variants reached through the OTHER public compile entry point
 * lwan_tpl_compile_string (which calls the same lwan_tpl_compile_string_full
 * -> parse_string -> parser_shutdown -> post_process_template chain but with
 * a different flag set, a path no existing harness drives).
 *
 * Strategy:
 *  - EXPLORE FIRST: drive lwan_tpl_compile_string (the uncovered sibling
 *    entry point) with the same bytes, before the anchored call. On the
 *    vulnerable build the crash fires here or in the anchored call below; on
 *    the fixed build the whole harness runs and the fuzzer explores both
 *    entry points and both flag combinations.
 *  - ANCHOR: lwan_tpl_compile_string_full with LWAN_TPL_FLAG_CONST_TEMPLATE,
 *    the exact mapping the reference harness and recorded PoC used.
 *  - ORACLE: both entry points must agree on compile success/failure for the
 *    identical template text. lwan_tpl_compile_string is documented as
 *    equivalent to lwan_tpl_compile_string_full with the default flag, so a
 *    disagreement in accept/reject (one produces a tpl, the other NULL) for
 *    the same source indicates the post-process validation diverged -- a
 *    relation any correct implementation preserves regardless of flags that
 *    only affect runtime storage, not grammatical validity.
 */

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    static char copy[32768];

    if (size == 0)
        return 0;
    if (size > sizeof(copy) - 1)
        size = sizeof(copy) - 1;
    memcpy(copy, data, size);
    copy[size] = '\0';

    /* ------------------------------------------------------------------ *
     * EXPLORE BEFORE ANCHOR: sibling public entry point lwan_tpl_compile_*
     * string(). Same chain, different (default) flag set. No existing
     * harness reaches it. Reaching post_process_template through this path
     * is itself new coverage; on the vulnerable build it may crash here.
     * ------------------------------------------------------------------ */
    struct lwan_tpl *tpl_default =
        lwan_tpl_compile_string(copy, file_list_desc);

    /* ------------------------------------------------------------------ *
     * ANCHOR: exact bytes-to-API mapping of the reference harness/PoC.
     * ------------------------------------------------------------------ */
    struct lwan_tpl *tpl_const = lwan_tpl_compile_string_full(
        copy, file_list_desc, LWAN_TPL_FLAG_CONST_TEMPLATE);

    /* ------------------------------------------------------------------ *
     * METAMORPHIC ORACLE: the two public compile entry points differ only
     * in a storage flag, never in grammatical acceptance. For the same
     * template source they must agree on whether compilation succeeds.
     * A divergence means post_process_template's validation outcome is
     * flag-dependent -- a symptom the sanitizer cannot see and that a fix
     * suppressing only the OOB read could leave behind.
     * ------------------------------------------------------------------ */
    bool ok_default = (tpl_default != nullptr);
    bool ok_const = (tpl_const != nullptr);

    if (ok_default != ok_const) {
        fprintf(stderr,
                "[oracle:compile-flag-agreement] lwan_tpl_compile_string=%d "
                "lwan_tpl_compile_string_full(CONST)=%d for identical source "
                "(size=%zu)\n",
                (int)ok_default, (int)ok_const, size);
        if (tpl_default)
            lwan_tpl_free(tpl_default);
        if (tpl_const)
            lwan_tpl_free(tpl_const);
        std::abort();
    }

    if (tpl_default)
        lwan_tpl_free(tpl_default);
    if (tpl_const)
        lwan_tpl_free(tpl_const);

    return (tpl_default || tpl_const) ? 1 : 0;
}