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
 * Root cause under investigation:
 *   post_process_template() walks parser->chunks looking for a closing chunk
 *   that matches an opening ACTION_IF_VARIABLE_NOT_EMPTY / ACTION_START_ITER
 *   chunk. It advances a cursor (chunk++) past the array bounds when the
 *   matching end-chunk is never found with the expected data pointer, reading
 *   chunk->action off the end of the heap-allocated chunk array.
 *
 * The reference harness drives the PoC through lwan_tpl_compile_string_full()
 * with LWAN_TPL_FLAG_CONST_TEMPLATE. To add NEW evidence we:
 *
 *   1. Route the SAME input shape through the sibling public entry point
 *      lwan_tpl_compile_string() (which calls lwan_tpl_compile_string_full
 *      with flags==0, i.e. NOT a const template). This is a different call
 *      path / flag state into the exact same post_process_template region,
 *      so a fix that only hardened the const-template path leaves this one.
 *
 *   2. Add a metamorphic/idempotence oracle that no sanitizer performs:
 *      compilation success must be deterministic for a given input. We compile
 *      the same template twice through the same entry point; if one call
 *      succeeds and the other fails, the compiler's internal state is being
 *      corrupted across runs (e.g. by the out-of-bounds walk clobbering
 *      something), which is an invariant violation any correct implementation
 *      must not exhibit.
 */

static int compile_via_plain(const char *s)
{
    struct lwan_tpl *tpl = lwan_tpl_compile_string(s, file_list_desc);
    if (tpl) {
        lwan_tpl_free(tpl);
        return 1;
    }
    return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    /* Same bytes-to-API mapping as the reference harness: NUL-terminated
     * copy of the raw input, no length prefix, no re-encoding. */
    char *copy = (char *)malloc(size + 1);
    if (!copy)
        return 0;
    memcpy(copy, data, size);
    copy[size] = '\0';

    /* Primary path: the sibling public entry point (flags == 0, non-const
     * template). Different entry/flag state into post_process_template than
     * the already-covered lwan_tpl_compile_string_full(..., CONST) path. */
    int first = compile_via_plain(copy);

    /* Determinism / idempotence oracle: compiling the identical source a
     * second time through the same API must yield the same success result.
     * A divergence means compilation is not a pure function of its input,
     * which only happens if internal state was corrupted -- a bug no
     * sanitizer flags on its own. */
    int second = compile_via_plain(copy);

    if (first != second) {
        fprintf(stderr,
                "[oracle:tpl-compile-nondeterministic] "
                "lwan_tpl_compile_string gave %d then %d for identical input\n",
                first, second);
        std::abort();
    }

    free(copy);
    return first;
}