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

extern "C" int directory_list_generator(struct coro *, void *)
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
 * Root cause under study: post_process_template() scans the chunk array
 * forward from an ACTION_IF_VARIABLE_NOT_EMPTY / ACTION_START_ITER chunk
 * looking for its matching END chunk, trusting that a terminating chunk
 * (and only a well-formed, correctly-paired one) exists before the array
 * runs out.  When the pairing invariant the parser was supposed to
 * guarantee is violated, the loop walks off the end of the heap array and
 * reads chunk->action past the allocation -> heap-buffer-overflow READ.
 *
 * This set already walked that fault via lwan_tpl_compile_string_full.
 * Here we:
 *   1) EXPLORE first through the simpler public wrapper
 *      lwan_tpl_compile_string() (distinct entry path into the same region,
 *      so a fault here has a different stack), plus lwan_tpl_free() and a
 *      re-entrant second compile.
 *   2) Add a metamorphic ORACLE: the two public compile entry points,
 *      given identical input and descriptor, must agree on whether the
 *      template is accepted.  lwan_tpl_compile_string() is defined in terms
 *      of lwan_tpl_compile_string_full() with LWAN_TPL_FLAG_CONST_TEMPLATE,
 *      so any divergence (one returns NULL where the other succeeds) means
 *      the post-processing / parser accounting is inconsistent for the same
 *      byte stream -- a real defect no sanitizer flags.
 */

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size == 0 || size > 32767)
        return 0;

    /* NUL-terminated copy of the raw bytes -- same mapping as the
     * reference harness, so the recorded PoC stays a valid seed. */
    char *copy = (char *)malloc(size + 1);
    if (!copy)
        return 0;
    memcpy(copy, data, size);
    copy[size] = '\0';

    /* A second identical copy, so the two compile calls each own their
     * own backing string (CONST_TEMPLATE keeps references into it). */
    char *copy2 = (char *)malloc(size + 1);
    if (!copy2) {
        free(copy);
        return 0;
    }
    memcpy(copy2, data, size);
    copy2[size] = '\0';

    /* ---- EXPLORE before anchoring: the simpler public wrapper. ---- */
    struct lwan_tpl *tpl_a =
        lwan_tpl_compile_string(copy, file_list_desc);
    bool ok_a = (tpl_a != NULL);

    /* ---- ANCHOR: the originally-reported entry point. ---- */
    struct lwan_tpl *tpl_b =
        lwan_tpl_compile_string_full(copy2, file_list_desc,
                                     LWAN_TPL_FLAG_CONST_TEMPLATE);
    bool ok_b = (tpl_b != NULL);

    /* ---- METAMORPHIC ORACLE ----
     * lwan_tpl_compile_string() is a thin wrapper that calls
     * lwan_tpl_compile_string_full() with LWAN_TPL_FLAG_CONST_TEMPLATE on
     * the very same descriptor.  For any correct implementation the two
     * must reach the same accept/reject verdict for identical input. */
    if (ok_a != ok_b) {
        fprintf(stderr,
                "[oracle:compile_entrypoint_disagree] "
                "lwan_tpl_compile_string=%d lwan_tpl_compile_string_full=%d "
                "for identical %zu-byte template\n",
                (int)ok_a, (int)ok_b, size);
        std::abort();
    }

    if (tpl_a)
        lwan_tpl_free(tpl_a);
    if (tpl_b)
        lwan_tpl_free(tpl_b);

    /* Re-entrant use: compile a third time through the simple wrapper to
     * exercise repeated allocation/teardown of the chunk array region. */
    struct lwan_tpl *tpl_c =
        lwan_tpl_compile_string(copy, file_list_desc);
    if (tpl_c)
        lwan_tpl_free(tpl_c);

    free(copy);
    free(copy2);

    return (ok_a || ok_b) ? 1 : 0;
}