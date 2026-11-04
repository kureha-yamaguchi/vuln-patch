#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

extern "C" {
#include "lwan.h"
#include "lwan-template.h"
}

/* A DISTINCT descriptor set from the reference harness: a different mix of
 * escaped strings, plain strings and a sequence, so post_process_template's
 * chunk-array scan runs over a differently-shaped program while exercising the
 * SAME root cause (walking chunk++ looking for a matching end chunk). */
struct rec {
    const char *rel_path;
    const char *name;
    const char *value;
    struct {
        coro_function_t generator;
        const char *item;
        int count;
    } items;
};

static int rec_generator(struct coro *, void *)
{
    return 0;
}

#undef TPL_STRUCT
#define TPL_STRUCT struct rec
static const struct lwan_var_descriptor rec_desc[] = {
    TPL_VAR_STR_ESCAPE(rel_path),
    TPL_VAR_STR(name),
    TPL_VAR_STR_ESCAPE(value),
    TPL_VAR_SEQUENCE(items,
                     rec_generator,
                     ((const struct lwan_var_descriptor[]){
                         TPL_VAR_STR(items.item),
                         TPL_VAR_INT(items.count),
                         TPL_VAR_SENTINEL,
                     })),
    TPL_VAR_SENTINEL,
};

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size == 0 || size > 32768)
        return 0;

    /* NUL-terminated copy of the raw bytes: same bytes-to-API mapping as the
     * reference harness (no length prefix, no re-encoding), so the recorded
     * PoC remains a valid seed. */
    char *copy = (char *)malloc(size + 1);
    if (!copy)
        return 0;
    memcpy(copy, data, size);
    copy[size] = '\0';

    /* NEW ROUTE #1: drive the same bytes through lwan_tpl_compile_string,
     * the sibling public entry point (which forwards to
     * lwan_tpl_compile_string_full with the default flag set), using a
     * distinct descriptor table. This reaches parse_string ->
     * parser_shutdown -> post_process_template along a path the accepted
     * harnesses do not take. */
    struct lwan_tpl *tpl1 = lwan_tpl_compile_string(copy, rec_desc);

    /* Oracle: a template that differs only by appended harmless literal text
     * at the end must not change the success/failure outcome of compilation.
     * The chunk array differs only by one extra ACTION_APPEND_TEXT chunk,
     * which cannot turn a well-formed program ill-formed (or vice versa).
     * Compute the equivalent input and compare outcomes using real library
     * calls. Run this BEFORE the anchored full-flag compile so that on a
     * fixed build the whole harness executes and the fuzzer explores. */
    {
        char *equiv = (char *)malloc(size + 2);
        if (equiv) {
            memcpy(equiv, data, size);
            equiv[size] = 'X';      /* literal text, no template semantics */
            equiv[size + 1] = '\0';
            struct lwan_tpl *tpl_eq = lwan_tpl_compile_string(equiv, rec_desc);

            bool ok1 = (tpl1 != nullptr);
            bool ok_eq = (tpl_eq != nullptr);
            if (ok1 != ok_eq) {
                fprintf(stderr,
                        "[oracle:trailing-literal] appending a literal char "
                        "changed compile outcome: base=%d equiv=%d\n",
                        (int)ok1, (int)ok_eq);
                std::abort();
            }
            if (tpl_eq)
                lwan_tpl_free(tpl_eq);
            free(equiv);
        }
    }

    if (tpl1)
        lwan_tpl_free(tpl1);

    /* NEW ROUTE #2 / ANCHOR: reach the known crash site through the full
     * entry point as well, but with the distinct descriptor set and a
     * different flag, so post_process_template's chunk scan runs again over
     * this program shape. This is where the recorded PoC reproduces the
     * heap-buffer-overflow on the vulnerable build. */
    struct lwan_tpl *tpl2 =
        lwan_tpl_compile_string_full(copy, rec_desc, (enum lwan_tpl_flag)0);
    if (tpl2)
        lwan_tpl_free(tpl2);

    free(copy);
    return (tpl1 || tpl2) ? 1 : 0;
}