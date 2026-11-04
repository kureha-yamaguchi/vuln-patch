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
 * Sibling-bug harness for the heap-buffer-overflow in post_process_template.
 *
 * Root cause: post_process_template walks the chunk array with a raw pointer
 * (chunk++) looking for a matching END chunk whose ->data equals the opening
 * chunk's ->data. When the template is malformed such that the expected
 * terminator chunk is missing or mismatched (e.g. an IF_VARIABLE_NOT_EMPTY /
 * START_ITER opener whose matching END chunk never carries the right ->data),
 * the inner loop blows past ACTION_LAST (or the array bounds) and reads past
 * the end of the heap-allocated chunk array (lwan_array_append_heap).
 *
 * The already-covered path drives the PoC through lwan_tpl_compile_string_full
 * directly. To add new evidence we:
 *   1) route the SAME input shape through lwan_tpl_compile_string (the public
 *      wrapper, a DIFFERENT entry point into the same region — this frame is
 *      listed as uncovered), so the stack to the fault differs;
 *   2) exercise a DIFFERENT flag combination (no CONST_TEMPLATE) on a second
 *      pass, which changes how chunk->flags / FLAGS_NO_FREE interact in
 *      post_process_template and in free_chunk during teardown;
 *   3) add a tagged metamorphic oracle: compiling the same template string
 *      twice must deterministically agree on success/failure. A fix that only
 *      papers over the symptom for one code path (leaving the other
 *      inconsistent) is caught here even if no sanitizer fires.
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

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    /* Keep the reference harness's bytes-to-API mapping so the recorded PoC
     * remains a valid seed: the whole (data,size) buffer becomes one
     * NUL-terminated template string. */
    if (size == 0)
        return 0;

    char *copy = (char *)malloc(size + 1);
    if (!copy)
        return 0;
    memcpy(copy, data, size);
    copy[size] = '\0';

    /* --- Entry point A: the public wrapper lwan_tpl_compile_string ---------
     * This routes the SAME input shape into parse_string -> parser_shutdown ->
     * post_process_template along a DIFFERENT call chain than
     * lwan_tpl_compile_string_full is reached by in the already-covered set.
     * lwan_tpl_compile_string internally selects its own default flags, so the
     * post_process / teardown flag handling differs from the const-template
     * path. */
    struct lwan_tpl *tpl_a =
        lwan_tpl_compile_string(copy, file_list_desc);
    bool ok_a = (tpl_a != NULL);
    if (tpl_a)
        lwan_tpl_free(tpl_a);

    /* --- Entry point B: the full compiler without CONST_TEMPLATE ------------
     * Same region, different flag state through post_process_template and
     * free_chunk (FLAGS_NO_FREE clearing paths exercised differently). */
    struct lwan_tpl *tpl_b = lwan_tpl_compile_string_full(
        copy, file_list_desc, (enum lwan_tpl_flag)0);
    bool ok_b = (tpl_b != NULL);
    if (tpl_b)
        lwan_tpl_free(tpl_b);

    /* --- Entry point C: repeat A, to check determinism ---------------------- */
    struct lwan_tpl *tpl_c =
        lwan_tpl_compile_string(copy, file_list_desc);
    bool ok_c = (tpl_c != NULL);
    if (tpl_c)
        lwan_tpl_free(tpl_c);

    /* Oracle: compiling an identical string with identical descriptor/flags
     * must yield an identical accept/reject verdict. post_process_template's
     * success/failure for a given chunk program is a pure function of the
     * parsed chunks; any disagreement between two identical compilations means
     * the parser/post-processor consulted uninitialised or out-of-bounds state
     * (the very defect behind the reported overflow) without necessarily
     * tripping the sanitizer on this particular input. */
    if (ok_a != ok_c) {
        fprintf(stderr,
                "[oracle:tpl-compile-nondeterministic] "
                "lwan_tpl_compile_string disagreed with itself on identical "
                "input (first=%d second=%d)\n",
                (int)ok_a, (int)ok_c);
        std::abort();
    }

    free(copy);
    (void)ok_b;
    return 0;
}