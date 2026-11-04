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

/*
 * ROOT CAUSE
 * ----------
 * post_process_template() walks the chunk array. For an
 * ACTION_IF_VARIABLE_NOT_EMPTY (and for ACTION_START_ITER) it scans forward
 * expecting to find a matching terminator chunk (END_IF_VARIABLE_NOT_EMPTY /
 * END_ITER) before reaching ACTION_LAST; the inner loop blindly does chunk++
 * and reads chunk->action/chunk->data. The original PoC
 * "{{rel_path?}}{{/rel_path}}" produces an IF-not-empty chunk whose matching
 * end chunk's ->data (compared with prev_chunk->data) never satisfies the
 * break condition, so the scan walks off the end of the heap array — a READ
 * of size 4 past the allocation made by emit_chunk/lwan_array_append_heap.
 *
 * The assumption violated: "every opener chunk has a matching, correctly
 * tagged closer somewhere before ACTION_LAST, and the forward scan therefore
 * terminates inside the array." Any template whose chunk nesting is
 * mismatched / cross-linked in a way the parser accepts but post_process
 * cannot resolve is a sibling.
 *
 * WIN A DIFFERENT WAY
 * -------------------
 * 1. Entry point: the existing set drives bytes through
 *    lwan_tpl_compile_string_full. We instead drive the SAME byte shape
 *    through lwan_tpl_compile_string (the depth-0 route-in wrapper, which
 *    forwards to _full with LWAN_TPL_FLAG_NO_... defaults), giving a different
 *    call stack into the region.
 * 2. Add a metamorphic / consistency ORACLE that no sanitizer performs:
 *    compiling the SAME template string twice with the SAME descriptor must
 *    agree on whether it is a valid template (both succeed or both fail).
 *    A fix that only suppressed the overflow symptom but left the
 *    post-processing nondeterministic (e.g. reading uninitialised terminator
 *    data) would be caught here even when ASAN stays silent.
 */

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size == 0)
        return 0;
    if (size > 32767)
        size = 32767;

    char *copy = (char *)malloc(size + 1);
    if (!copy)
        return 0;
    memcpy(copy, data, size);
    copy[size] = '\0';

    /* Route in through lwan_tpl_compile_string (different entry, same region)
     * rather than _full, so the stack into post_process_template differs from
     * the already-covered path. */
    struct lwan_tpl *tpl1 =
        lwan_tpl_compile_string(copy, file_list_desc);

    /* Compile a second time to check determinism of the compile verdict.
     * post_process_template is where a template is finally accepted/rejected;
     * two identical inputs must reach the same verdict. */
    struct lwan_tpl *tpl2 =
        lwan_tpl_compile_string(copy, file_list_desc);

    bool ok1 = (tpl1 != nullptr);
    bool ok2 = (tpl2 != nullptr);

    if (ok1 != ok2) {
        fprintf(stderr,
                "[oracle:compile-determinism] same template produced "
                "different compile verdicts (%d vs %d)\n",
                (int)ok1, (int)ok2);
        std::abort();
    }

    if (tpl1)
        lwan_tpl_free(tpl1);
    if (tpl2)
        lwan_tpl_free(tpl2);

    free(copy);
    return 0;
}