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
 * Root-cause note.
 *
 * post_process_template() walks the chunk array looking for the matching
 * END chunk of a START (ACTION_IF_VARIABLE_NOT_EMPTY / ACTION_START_ITER),
 * incrementing a raw pointer `chunk++` until it finds one whose `data`
 * matches `prev_chunk->data`. If the parser ever emits a START chunk WITHOUT
 * a correctly-paired END chunk inside the same array, the inner loop walks off
 * the end of the heap-allocated chunk array (the original PoC:
 * "{{rel_path?}}{{/rel_path}}" produces a mismatched pair so the terminating
 * ACTION_LAST sentinel is never recognised as a match and the read runs past
 * the allocation).
 *
 * The sibling-hunting strategy here:
 *   - Anchor on the exact bytes->API mapping of the reference harness so the
 *     recorded PoC remains a valid seed.
 *   - Diverge by driving the SAME compiled template through BOTH public
 *     entry points (lwan_tpl_compile_string_full with various flags, and
 *     lwan_tpl_compile_string) so the post_process loop runs under different
 *     flag combinations and const/non-const handling.
 *   - Add a metamorphic oracle: compiling the same template string twice must
 *     agree on success/failure. A fix that non-deterministically masks the
 *     overflow (e.g. by relying on uninitialised terminator data) would
 *     disagree.
 */

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size == 0)
        return 0;

    /* Carve a NUL-terminated copy, matching the reference mapping (no length
     * prefix, no re-encoding: the whole buffer is the template string). */
    if (size > 32767)
        size = 32767;

    char *copy = static_cast<char *>(malloc(size + 1));
    if (!copy)
        return 0;
    memcpy(copy, data, size);
    copy[size] = '\0';

    /* Primary path: the exact call the reference harness makes. This keeps the
     * recorded PoC live and reaches post_process_template via parse_string. */
    struct lwan_tpl *tpl1 = lwan_tpl_compile_string_full(
        copy, file_list_desc, LWAN_TPL_FLAG_CONST_TEMPLATE);

    /* Sibling path A: same input, but WITHOUT the const-template flag. This
     * drives the identical parse/post_process code but with different chunk
     * flag handling (FLAGS_NO_FREE clearing in post_process depends on this),
     * and exercises free_chunk_array / free_chunk teardown differently. */
    struct lwan_tpl *tpl2 = lwan_tpl_compile_string_full(
        copy, file_list_desc, (enum lwan_tpl_flag)0);

    /* Sibling path B: the thinner public wrapper lwan_tpl_compile_string,
     * an uncovered route-in that funnels into the same crash frames. */
    struct lwan_tpl *tpl3 =
        lwan_tpl_compile_string(copy, file_list_desc);

    /* Metamorphic oracle: compiling the same bytes a second time through the
     * same entry point must yield the same success/failure outcome. The
     * template compiler is a pure function of (string, descriptor, flags);
     * any divergence indicates reliance on stale/undefined chunk-array state
     * downstream of the overflowed read. */
    struct lwan_tpl *tpl1b = lwan_tpl_compile_string_full(
        copy, file_list_desc, LWAN_TPL_FLAG_CONST_TEMPLATE);

    bool a = (tpl1 != nullptr);
    bool b = (tpl1b != nullptr);
    if (a != b) {
        fprintf(stderr,
                "[oracle:tpl-nondeterministic-compile] same template string "
                "compiled to differing success (%d vs %d)\n",
                (int)a, (int)b);
        std::abort();
    }

    if (tpl1)
        lwan_tpl_free(tpl1);
    if (tpl1b)
        lwan_tpl_free(tpl1b);
    if (tpl2)
        lwan_tpl_free(tpl2);
    if (tpl3)
        lwan_tpl_free(tpl3);

    free(copy);
    return 0;
}