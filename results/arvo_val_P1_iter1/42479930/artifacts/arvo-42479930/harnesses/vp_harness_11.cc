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

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    /* Carve a NUL-terminated string from the raw bytes, exactly as the
     * reference harness maps (data,size) to the API: no length prefix, no
     * re-encoding. This keeps the recorded PoC a valid seed. */
    if (size == 0)
        return 0;
    if (size > 32767)
        size = 32767;

    char *copy = (char *)malloc(size + 1);
    if (!copy)
        return 0;
    memcpy(copy, data, size);
    copy[size] = '\0';

    /* ---- EXPLORE BEFORE ANCHOR ----
     * Route the SAME input shape through the sibling entry point
     * lwan_tpl_compile_string(), which the existing set never touches. It
     * forwards to lwan_tpl_compile_string_full() with the default
     * (non-CONST) flag set, so the chunk FLAGS_NO_FREE handling in
     * post_process_template / free_chunk differs from the CONST path the
     * original crash walked. This reaches the touched region along a
     * different flag configuration. */
    struct lwan_tpl *tpl_a = lwan_tpl_compile_string(copy, file_list_desc);
    bool ok_a = (tpl_a != nullptr);

    /* Oracle: compiling the identical string a second time, with the
     * identical descriptor and flags, must yield the identical verdict.
     * The compiler is a pure function of (string, descriptor, flags);
     * any divergence means parse state leaked between runs or the result
     * depends on uninitialised/stale memory -- a correctness violation no
     * sanitizer reports (both runs may individually "succeed"). */
    struct lwan_tpl *tpl_b = lwan_tpl_compile_string(copy, file_list_desc);
    bool ok_b = (tpl_b != nullptr);

    if (ok_a != ok_b) {
        fprintf(stderr,
                "[oracle:compile-determinism] lwan_tpl_compile_string gave "
                "different verdicts for identical input (%d vs %d)\n",
                (int)ok_a, (int)ok_b);
        std::abort();
    }

    if (tpl_b)
        lwan_tpl_free(tpl_b);

    /* ---- ANCHOR ----
     * Now drive the same bytes through the original CONST-template path.
     * On the vulnerable build the recorded PoC faults here; on the fixed
     * build execution reaches this point having already exercised the
     * sibling entry point and the determinism oracle above. */
    struct lwan_tpl *tpl_c = lwan_tpl_compile_string_full(
        copy, file_list_desc, LWAN_TPL_FLAG_CONST_TEMPLATE);

    /* Cross-mode oracle: whether a template compiles should not depend on
     * the CONST flag -- that flag only controls memory ownership, not
     * grammar validity. If one mode accepts and the other rejects the very
     * same string, the parser's post-processing is treating the two flag
     * paths inconsistently, which is exactly the kind of flag-dependent
     * chunk handling the crashing region performs. */
    bool ok_c = (tpl_c != nullptr);
    if (ok_a != ok_c) {
        fprintf(stderr,
                "[oracle:flag-consistency] compile verdict depends on "
                "CONST_TEMPLATE flag (non-const=%d const=%d)\n",
                (int)ok_a, (int)ok_c);
        std::abort();
    }

    if (tpl_a)
        lwan_tpl_free(tpl_a);
    if (tpl_c)
        lwan_tpl_free(tpl_c);

    free(copy);
    return 0;
}