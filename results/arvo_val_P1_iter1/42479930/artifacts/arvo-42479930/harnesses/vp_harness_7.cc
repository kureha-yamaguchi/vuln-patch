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
 * Root cause of the reported heap-buffer-overflow:
 *
 * post_process_template() walks the parser's chunk array and, when it sees an
 * ACTION_IF_VARIABLE_NOT_EMPTY or ACTION_START_ITER chunk, it runs an inner
 * loop that increments `chunk++` looking for the matching END chunk. It only
 * stops the inner loop when it finds ACTION_LAST — but ACTION_LAST is a
 * *terminator sentinel* that the parser is assumed to always emit at the end of
 * the chunk array. The read at line 1007 is an unconditional READ of
 * chunk->action while walking forward.
 *
 * The PoC "{{rel_path?}}{{/rel_path}}" produces an IF_VARIABLE_NOT_EMPTY chunk
 * whose matching END chunk has a *different* data pointer (the `?` section and
 * the `/` section don't agree on prev_chunk->data), so the `chunk->data ==
 * prev_chunk->data` equality test never breaks the loop and the walker runs off
 * the end of the chunk array reading past the allocation sized at emit_chunk /
 * lwan_array_append_heap.
 *
 * SIBLING SURFACE: any template that opens a section whose matching close either
 * never comes or mismatches the open's data pointer drives the same unbounded
 * forward walk. That is both the `?`/`/` (IF_VARIABLE_NOT_EMPTY) family and the
 * `#`/`/` (START_ITER / ITER) family, and nestings/interleavings of the two.
 *
 * STRATEGY:
 *   - EXPLORE before anchoring: drive lwan_tpl_compile_string() (the sibling
 *     public entry point not reached by any existing target) on a derived
 *     input first, so its route-in frame and lwan_tpl_free get covered even on
 *     the vulnerable build where the anchored call aborts.
 *   - ANCHOR: feed the raw fuzz bytes to lwan_tpl_compile_string_full exactly
 *     as the reference harness does.
 *   - ORACLE: compilation of a template must be deterministic. Compile the same
 *     string twice and require that success/failure agrees. A fix that merely
 *     papers over the overread by leaving the walker in an inconsistent state
 *     could make the second compile diverge; divergence is reported.
 */

static int compile_ok(const char *s, enum lwan_tpl_flag flags)
{
    struct lwan_tpl *tpl =
        lwan_tpl_compile_string_full(s, file_list_desc, flags);
    if (tpl) {
        lwan_tpl_free(tpl);
        return 1;
    }
    return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    static char copy[32768];

    if (size > sizeof(copy) - 1)
        size = sizeof(copy) - 1;
    memcpy(copy, data, size);
    copy[size] = '\0';

    /*
     * EXPLORE FIRST: reach the sibling route-in lwan_tpl_compile_string() and
     * lwan_tpl_free on a *derived* string so that, on the vulnerable build,
     * these frames are covered even though the anchored call below will abort
     * on the recorded PoC.
     *
     * Derive by wrapping the payload in an iteration section, which exercises
     * the START_ITER branch of post_process_template on a different-but-related
     * path (the `#`/ITER sibling of the `?`/IF_VARIABLE_NOT_EMPTY crash).
     */
    {
        static char wrapped[32768 + 64];
        int n = snprintf(wrapped, sizeof(wrapped),
                         "{{#file_list}}%s{{/file_list}}", copy);
        if (n > 0 && (size_t)n < sizeof(wrapped)) {
            struct lwan_tpl *t =
                lwan_tpl_compile_string(wrapped, file_list_desc);
            if (t)
                lwan_tpl_free(t);
        }
    }

    /*
     * ORACLE: determinism of compilation. Compile the raw input twice through
     * the sibling (non-CONST) flag path; a correct implementation must return
     * the same success/failure both times for the same input.
     *
     * This runs BEFORE the anchored CONST-template compile. On the vulnerable
     * build the PoC may overread here already (same root cause, different flag
     * path => a distinct entry into post_process_template), which is itself a
     * sibling finding. On a fixed build it establishes the determinism oracle.
     */
    int first = compile_ok(copy, (enum lwan_tpl_flag)0);
    int second = compile_ok(copy, (enum lwan_tpl_flag)0);
    if (first != second) {
        fprintf(stderr,
                "[oracle:compile-determinism] same template compiled to "
                "different success results: %d vs %d\n",
                first, second);
        abort();
    }

    /*
     * ANCHOR: reproduce the exact bytes-to-API mapping of the reference harness
     * so the recorded PoC remains a valid seed and reaches the known crash
     * site in post_process_template via parse_string / parser_shutdown.
     */
    struct lwan_tpl *tpl = lwan_tpl_compile_string_full(
        copy, file_list_desc, LWAN_TPL_FLAG_CONST_TEMPLATE);
    if (tpl)
        lwan_tpl_free(tpl);

    return tpl ? 1 : 0;
}