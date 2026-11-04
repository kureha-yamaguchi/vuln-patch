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
 * ROOT CAUSE under study:
 *
 *   post_process_template() walks the chunk array that parser_identifier()
 *   grew via emit_chunk()/lwan_array_append_heap().  When it meets an
 *   ACTION_IF_VARIABLE_NOT_EMPTY (or ACTION_START_ITER) chunk it scans
 *   FORWARD with `chunk++` looking for the matching END chunk, guarded only
 *   by ACTION_LAST.  The recorded PoC "{{rel_path?}}{{/rel_path}}" produces a
 *   chunk layout where that forward scan runs past the end of the heap array
 *   -> heap-buffer-overflow READ of size 4 (reading chunk->action).
 *
 * The invariant that is violated: for every "open" control chunk emitted
 * there must exist a matching "close" chunk BEFORE the terminating
 * ACTION_LAST, and the whole structure must be well balanced.  A malformed /
 * unbalanced template breaks that assumption yet post_process_template still
 * trusts it.
 *
 * SIBLING EXPLORATION:
 *   - We keep the exact bytes-to-API mapping of the reference harness (NUL
 *     terminated copy -> lwan_tpl_compile_string_full) so the seeded PoC
 *     still triggers.
 *   - We additionally drive the SAME parsed input through
 *     lwan_tpl_compile_string() (the sibling public entry point that was NOT
 *     covered by earlier harnesses -> different call-order into
 *     parse_string/parser_shutdown/post_process_template).
 *   - We add a metamorphic oracle: compilation of the same template string
 *     must be DETERMINISTIC.  Two independent compiles of identical input
 *     must agree on success/failure.  A fix that only papers over the symptom
 *     for one path (or leaves the parser in a nondeterministic state after an
 *     overflow-adjacent input) will disagree and be caught here.
 */

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size == 0)
        return 0;

    /* Same mapping as the reference harness: NUL-terminated copy. */
    char *copy = (char *)malloc(size + 1);
    if (!copy)
        return 0;
    memcpy(copy, data, size);
    copy[size] = '\0';

    /* Anchor path: the exact call the PoC was shaped for. */
    struct lwan_tpl *tpl_full = lwan_tpl_compile_string_full(
        copy, file_list_desc, LWAN_TPL_FLAG_CONST_TEMPLATE);
    bool ok_full = tpl_full != nullptr;
    if (tpl_full)
        lwan_tpl_free(tpl_full);

    /* Sibling entry point: lwan_tpl_compile_string() (uncovered route-in).
     * It reaches parse_string -> parser_shutdown -> post_process_template
     * through a different public API with different default flags. */
    struct lwan_tpl *tpl_simple =
        lwan_tpl_compile_string(copy, file_list_desc);
    bool ok_simple = tpl_simple != nullptr;
    if (tpl_simple)
        lwan_tpl_free(tpl_simple);

    /* Metamorphic / determinism oracle: recompile the same string via the
     * same full API a second time. A correct, side-effect-free compiler must
     * yield the same accept/reject verdict for identical input (the template
     * flags match the first full compile).  Disagreement signals a parser
     * that leaves global/state residue across compiles -- exactly the kind of
     * bug a symptom-only fix to post_process_template could introduce. */
    struct lwan_tpl *tpl_full2 = lwan_tpl_compile_string_full(
        copy, file_list_desc, LWAN_TPL_FLAG_CONST_TEMPLATE);
    bool ok_full2 = tpl_full2 != nullptr;
    if (tpl_full2)
        lwan_tpl_free(tpl_full2);

    if (ok_full != ok_full2) {
        fprintf(stderr,
                "[oracle:deterministic-compile] identical template gave "
                "differing verdicts across two compiles (%d vs %d)\n",
                (int)ok_full, (int)ok_full2);
        free(copy);
        std::abort();
    }

    free(copy);
    (void)ok_simple;
    return 0;
}