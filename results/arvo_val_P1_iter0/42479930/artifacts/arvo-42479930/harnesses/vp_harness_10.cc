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
 * Root cause under probe: post_process_template() scans forward from an
 * ACTION_IF_VARIABLE_NOT_EMPTY / ACTION_START_ITER chunk for the matching
 * end chunk by comparing chunk->data; if the closing tag names a different
 * variable the comparison never succeeds and the scan reads past the chunk
 * array (heap-buffer-overflow READ) instead of being stopped by ACTION_LAST.
 *
 * This harness diverges from the reference target in two ways:
 *   1) It routes the SAME input bytes through lwan_tpl_compile_string()
 *      (the thin public wrapper that was NOT walked by the earlier set),
 *      producing a distinct stack into parse_string/parser_shutdown/
 *      post_process_template.
 *   2) It adds a determinism/idempotence oracle: compiling the identical
 *      template string twice must agree on success-vs-failure. The chunk
 *      post-processing depends only on the parsed program, which is a pure
 *      function of the input string + descriptor, so any correct
 *      implementation must return the same verdict for both runs. A fix
 *      that only papers over the overflow (e.g. by leaving the chunk array
 *      in an inconsistent state on the first pass) can be caught here even
 *      when no sanitizer fires.
 */

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size == 0 || size > 32768)
        return 0;

    /* Copy into a NUL-terminated buffer; (data,size) -> string, same mapping
     * as the reference harness so the recorded PoC remains a valid seed. */
    char *copy = static_cast<char *>(malloc(size + 1));
    if (!copy)
        return 0;
    memcpy(copy, data, size);
    copy[size] = '\0';

    /* Entry point A: the thin public wrapper (sibling entry into the region). */
    struct lwan_tpl *tpl_a =
        lwan_tpl_compile_string(copy, file_list_desc);

    /* Entry point B: the full form, const-template mode, on the SAME bytes.
     * Both reach parse_string -> parser_shutdown -> post_process_template. */
    struct lwan_tpl *tpl_b =
        lwan_tpl_compile_string_full(copy, file_list_desc,
                                     LWAN_TPL_FLAG_CONST_TEMPLATE);

    bool ok_a = (tpl_a != nullptr);
    bool ok_b = (tpl_b != nullptr);

    /* Oracle: two compilations of the identical template string must reach the
     * same success/failure verdict. The only difference between the calls is
     * the template-flag (const vs non-const), which does not affect whether a
     * program is structurally valid (whether a matching end-chunk exists for
     * each conditional/iter). A disagreement means post_process_template's
     * structural validation is non-deterministic / flag-sensitive, which no
     * correct implementation permits. */
    if (ok_a != ok_b) {
        fprintf(stderr,
                "[oracle:tpl-compile-determinism] lwan_tpl_compile_string=%d "
                "lwan_tpl_compile_string_full=%d disagree for identical input\n",
                (int)ok_a, (int)ok_b);
        std::abort();
    }

    /* Idempotence of the verdict: recompile once more via the full form and
     * confirm it still agrees. This re-drives the same input through the
     * region a third time (re-entrant use) and catches state that leaks
     * between compilations. */
    struct lwan_tpl *tpl_c =
        lwan_tpl_compile_string_full(copy, file_list_desc,
                                     LWAN_TPL_FLAG_CONST_TEMPLATE);
    bool ok_c = (tpl_c != nullptr);
    if (ok_c != ok_b) {
        fprintf(stderr,
                "[oracle:tpl-compile-idempotence] repeated compile verdict "
                "changed: first=%d second=%d\n",
                (int)ok_b, (int)ok_c);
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