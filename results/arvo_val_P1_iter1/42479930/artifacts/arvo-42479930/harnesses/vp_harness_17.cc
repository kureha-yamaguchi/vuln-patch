#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

extern "C" {
#include "lwan.h"
#include "lwan-template.h"
}

/*
 * Root-cause analysis harness.
 *
 * Original crash: heap-buffer-overflow READ in post_process_template.
 * The faulting frame walks the compiled chunk array: for an
 * ACTION_IF_VARIABLE_NOT_EMPTY (or ACTION_START_ITER) chunk it scans
 * forward with `chunk++` looking for a matching END chunk, and for the
 * ACTION_END_* case it indexes BACK into the chunk array via
 * chunk_array_get_elem(start_index). The underlying assumption is that
 * every opening construct ({{var?}} / {{#iter}}) has a well-formed,
 * correctly-nested closing construct ({{/var}} / {{/iter}}) and that the
 * recorded indices stay inside the allocated chunk array. The PoC
 * ({{rel_path?}}{{/rel_path}}) violates the nesting bookkeeping so the
 * forward/backward walk runs off the end of the heap array.
 *
 * To add NEW evidence rather than re-walk the known path, this harness:
 *
 *   1. Uses a DIFFERENT entry point for the main anchored call:
 *      lwan_tpl_compile_string() (the 2-arg wrapper, LWAN_TPL_FLAG_NONE)
 *      instead of lwan_tpl_compile_string_full(..., CONST_TEMPLATE).
 *      This changes the flags fed into the chunk/flag bookkeeping that
 *      post_process_template consumes, so the stack/flags differ.
 *
 *   2. Before the anchored call, drives the SAME bytes through extra
 *      compile passes (different flag combinations and a non-escaping
 *      descriptor) to exercise parser_init / parser_shutdown /
 *      post_process_template / free_chunk_array on different flag states.
 *
 *   3. Adds an [oracle] metamorphic check that no sanitizer performs:
 *      compilation success must be DETERMINISTIC and INDEPENDENT of the
 *      harness-chosen const-template flag for templates that contain no
 *      descriptor-dependent escaping differences. A disagreement in the
 *      success/failure outcome between two compiles of the identical
 *      source string signals that the chunk bookkeeping is leaking state
 *      or producing inconsistent accept/reject decisions -- exactly the
 *      kind of correctness drift a symptom-only fix would hide.
 */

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

/* A second, non-escaping descriptor so the same bytes drive a different
 * descriptor->append_to_strbuf path in post_process_template's
 * ACTION_VARIABLE branch. */
#undef TPL_STRUCT
#define TPL_STRUCT struct file_list
static const struct lwan_var_descriptor file_list_desc_noesc[] = {
    TPL_VAR_STR(full_path),
    TPL_VAR_STR(rel_path),
    TPL_VAR_STR(readme),
    TPL_VAR_SEQUENCE(file_list,
                     directory_list_generator,
                     ((const struct lwan_var_descriptor[]){
                         TPL_VAR_STR(file_list.icon),
                         TPL_VAR_STR(file_list.name),
                         TPL_VAR_SENTINEL,
                     })),
    TPL_VAR_SENTINEL,
};

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size == 0 || size > 32768)
        return 0;

    /* NUL-terminated copy of the raw fuzz bytes -- same bytes-to-API
     * mapping as the reference harness (no length prefix, no re-encoding). */
    char *copy = static_cast<char *>(malloc(size + 1));
    if (!copy)
        return 0;
    memcpy(copy, data, size);
    copy[size] = '\0';

    /* ---- EXPLORE BEFORE ANCHOR -------------------------------------- *
     * Drive the same source string through additional compile paths that
     * the original harness never exercised, varying flags/descriptor.
     * On the fixed build all of these run; on the vulnerable build the
     * anchored call at the end re-reaches the region, but via a different
     * entry point / flag state. */

    /* Pass A: non-escaping descriptor, no const flag. */
    struct lwan_tpl *tpl_a =
        lwan_tpl_compile_string(copy, file_list_desc_noesc);
    bool ok_a = (tpl_a != nullptr);
    if (tpl_a)
        lwan_tpl_free(tpl_a);

    /* Pass B: escaping descriptor, no const flag (2-arg wrapper path). */
    struct lwan_tpl *tpl_b = lwan_tpl_compile_string(copy, file_list_desc);
    bool ok_b = (tpl_b != nullptr);
    if (tpl_b)
        lwan_tpl_free(tpl_b);

    /* Pass C: escaping descriptor, const-template flag (full path). */
    struct lwan_tpl *tpl_c = lwan_tpl_compile_string_full(
        copy, file_list_desc, LWAN_TPL_FLAG_CONST_TEMPLATE);
    bool ok_c = (tpl_c != nullptr);
    if (tpl_c)
        lwan_tpl_free(tpl_c);

    /* ---- [oracle] DETERMINISM ---------------------------------------- *
     * Compile the identical source string a second time with the same
     * descriptor and flags as pass B. A correct compiler is a pure
     * function of (source, descriptor, flags): the accept/reject outcome
     * must not change between two calls on identical input. If it does,
     * the chunk bookkeeping is carrying state across invocations or
     * making inconsistent structural decisions -- a sibling of the
     * mis-tracked-nesting root cause that no sanitizer would flag. */
    struct lwan_tpl *tpl_b2 = lwan_tpl_compile_string(copy, file_list_desc);
    bool ok_b2 = (tpl_b2 != nullptr);
    if (tpl_b2)
        lwan_tpl_free(tpl_b2);

    if (ok_b != ok_b2) {
        fprintf(stderr,
                "[oracle:tpl_compile_nondeterministic] same source+desc "
                "produced different accept/reject outcomes (%d vs %d)\n",
                (int)ok_b, (int)ok_b2);
        free(copy);
        std::abort();
    }

    /* ---- [oracle] FLAG-INVARIANT STRUCTURAL ACCEPTANCE --------------- *
     * The CONST_TEMPLATE flag only affects chunk ownership/free policy,
     * not whether the template is structurally well formed. For the same
     * escaping descriptor, pass B (no const) and pass C (const) must
     * agree on whether the template compiles at all. A divergence means
     * the flag is leaking into the nesting/validation logic that
     * post_process_template relies on -- a correctness sibling of the
     * reported overflow. */
    if (ok_b != ok_c) {
        fprintf(stderr,
                "[oracle:tpl_const_flag_changes_acceptance] CONST flag "
                "altered structural acceptance (noconst=%d const=%d)\n",
                (int)ok_b, (int)ok_c);
        free(copy);
        std::abort();
    }

    (void)ok_a;

    free(copy);
    return 0;
}