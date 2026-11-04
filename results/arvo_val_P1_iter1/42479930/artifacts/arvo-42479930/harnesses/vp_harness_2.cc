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
 * Root cause under study:
 *
 * post_process_template() walks the chunk array looking for the END chunk
 * that closes an open block (ACTION_IF_VARIABLE_NOT_EMPTY / ACTION_START_ITER).
 * It advances `chunk++` in an inner loop that is only bounded by hitting
 * ACTION_LAST or a matching END chunk. The crash (heap-buffer-overflow READ
 * of size 4 at post_process_template reading chunk->action) happens because
 * the emit_chunk() array (lwan_array_append_heap) was reallocated / the END
 * marker it expects was never emitted, so the inner loop reads past the end of
 * the chunks array. The underlying assumption is: "for every opening block
 * chunk there exists a correctly-matching closing chunk, with a terminating
 * ACTION_LAST chunk present."
 *
 * The PoC "{{rel_path?}}{{/rel_path}}" opens an IF-NOT-EMPTY block on a
 * string-escaping variable then closes it in a way that violates the matching
 * invariant.
 *
 * Siblings: any other template that produces an unbalanced / mismatched
 * open/close block structure, or that stresses the same chunk-array walk
 * through the sibling iteration construct ({{#x}}...{{/x}}), empty-check
 * ({{x?}}...{{/x}}) and negated empty-check ({{x/}}...) forms, driven through
 * BOTH public compile entry points.
 */

static void exercise(const char *str, enum lwan_tpl_flag flags)
{
    struct lwan_tpl *tpl =
        lwan_tpl_compile_string_full(str, file_list_desc, flags);
    if (tpl)
        lwan_tpl_free(tpl);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    /* NUL-terminated copy of the raw fuzz bytes — same mapping as the
     * reference harness so the recorded PoC remains a valid seed. */
    if (size > 32767)
        size = 32767;

    char *copy = (char *)malloc(size + 1);
    if (!copy)
        return 0;
    memcpy(copy, data, size);
    copy[size] = '\0';

    /*
     * EXPLORE BEFORE ANCHORING.
     *
     * Before the known-crashing call path, drive the same bytes through the
     * sibling public entry point lwan_tpl_compile_string() (uncovered today),
     * which routes into the identical parse_string/parser_shutdown/
     * post_process_template chain but with DEFAULT flags rather than
     * LWAN_TPL_FLAG_CONST_TEMPLATE. The CONST flag toggles FLAGS_NO_FREE
     * handling that post_process_template clears on block chunks; running the
     * non-const path first probes whether the same unbalanced-block root cause
     * reaches a different fault (e.g. a free path divergence in
     * free_chunk_array / free_chunk) when NO_FREE is not set.
     *
     * On the fixed build this call simply returns; on a build where the fix
     * only hardened the CONST path it may expose a sibling.
     */
    {
        struct lwan_tpl *tpl =
            lwan_tpl_compile_string(copy, file_list_desc);
        if (tpl)
            lwan_tpl_free(tpl);
    }

    /*
     * Metamorphic / invariant oracle: compilation success must be a pure
     * function of (template text, descriptor). The template flags that differ
     * between the two public entry points only affect runtime rendering and
     * whether chunk data is freed — they must NOT change whether a template is
     * accepted or rejected, because acceptance is decided entirely by the
     * parser + post_process_template structural checks which are identical for
     * both flag sets.
     *
     * If one entry point accepts a template the other rejects, the structural
     * validation (the very code whose block-matching walk overflows) is
     * behaving inconsistently for the same input — a signal that the matching
     * invariant is being enforced differently on the two paths, which is
     * exactly the kind of gap a symptom-only fix would leave.
     */
    struct lwan_tpl *t_default =
        lwan_tpl_compile_string(copy, file_list_desc);
    bool ok_default = (t_default != NULL);

    struct lwan_tpl *t_const = lwan_tpl_compile_string_full(
        copy, file_list_desc, LWAN_TPL_FLAG_CONST_TEMPLATE);
    bool ok_const = (t_const != NULL);

    if (ok_default != ok_const) {
        fprintf(stderr,
                "[oracle:accept_mismatch] same template accepted by one "
                "compile entry point and rejected by the other "
                "(default=%d const=%d)\n",
                (int)ok_default, (int)ok_const);
        if (t_default)
            lwan_tpl_free(t_default);
        if (t_const)
            lwan_tpl_free(t_const);
        free(copy);
        std::abort();
    }

    if (t_default)
        lwan_tpl_free(t_default);
    if (t_const)
        lwan_tpl_free(t_const);

    /*
     * ANCHOR: reproduce the original call shape exactly (CONST flag), so the
     * recorded PoC still drives into post_process_template along the known
     * path. On the vulnerable build this is where the heap-buffer-overflow
     * fires; on the fixed build it returns and we have already added coverage
     * and oracle evidence above.
     */
    exercise(copy, LWAN_TPL_FLAG_CONST_TEMPLATE);

    free(copy);
    return 0;
}