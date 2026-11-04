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
    /* Carve a NUL-terminated string the same way the reference harness does:
     * raw bytes -> template source, no re-encoding, no length prefix. This keeps
     * the recorded PoC a valid seed. */
    if (size == 0)
        return 0;
    if (size > 32767)
        size = 32767;

    char *copy = (char *)malloc(size + 1);
    if (!copy)
        return 0;
    memcpy(copy, data, size);
    copy[size] = '\0';

    /* ENTRY POINT A: the non-const public wrapper lwan_tpl_compile_string.
     * This routes the SAME parsed state through post_process_template via a
     * different public entry than the reference harness (which always passes
     * LWAN_TPL_FLAG_CONST_TEMPLATE). The flag influences chunk->flags
     * (FLAGS_NO_FREE handling) that post_process_template mutates, so the
     * off-by-walk scan is exercised along a different flag path. */
    struct lwan_tpl *tpl_a =
        lwan_tpl_compile_string(copy, file_list_desc);

    /* ENTRY POINT B: the const-template full form, identical input. */
    struct lwan_tpl *tpl_b =
        lwan_tpl_compile_string_full(copy, file_list_desc,
                                     LWAN_TPL_FLAG_CONST_TEMPLATE);

    /* METAMORPHIC ORACLE:
     * Both entry points parse the SAME template source with the SAME variable
     * descriptor. The CONST_TEMPLATE flag only governs ownership/lifetime of
     * literal data (FLAGS_NO_FREE) — it does NOT change which templates are
     * grammatically valid. Therefore a correct implementation must AGREE on
     * whether a given source compiles: either both succeed or both fail. A
     * disagreement means one path's post_process_template validation accepted
     * (or rejected) a structure the other did not — exactly the kind of
     * asymmetry a partial fix (hardening one path only) would introduce. */
    bool ok_a = (tpl_a != nullptr);
    bool ok_b = (tpl_b != nullptr);

    if (ok_a != ok_b) {
        fprintf(stderr,
                "[oracle:tpl-entry-parity] compile parity mismatch: "
                "lwan_tpl_compile_string=%d lwan_tpl_compile_string_full(CONST)=%d\n",
                (int)ok_a, (int)ok_b);
        std::abort();
    }

    /* IDEMPOTENCE-style second pass: re-compiling the very same (freed-safe)
     * source string must again yield the same success/failure. This drives
     * post_process_template / parser_shutdown / free_chunk_array a second time
     * for the same bytes, surfacing any state that leaked across compiles or
     * any input-dependent nondeterminism in the bounds scan. */
    struct lwan_tpl *tpl_c =
        lwan_tpl_compile_string(copy, file_list_desc);
    bool ok_c = (tpl_c != nullptr);
    if (ok_c != ok_a) {
        fprintf(stderr,
                "[oracle:tpl-idempotent] repeated compile of identical source "
                "disagreed: first=%d second=%d\n",
                (int)ok_a, (int)ok_c);
        std::abort();
    }

    if (tpl_a)
        lwan_tpl_free(tpl_a);
    if (tpl_b)
        lwan_tpl_free(tpl_b);
    if (tpl_c)
        lwan_tpl_free(tpl_c);

    free(copy);
    return 0;
}