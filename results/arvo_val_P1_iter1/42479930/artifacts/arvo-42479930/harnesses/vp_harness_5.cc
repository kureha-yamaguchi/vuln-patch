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
 * ORIGINAL CRASH: heap-buffer-overflow READ in post_process_template.
 * The root cause is that post_process_template walks the chunk array with
 * `chunk++` searching for a matching END chunk (ACTION_END_IF_VARIABLE_NOT_EMPTY
 * / ACTION_END_ITER), and when the matching end is missing / mis-paired the
 * loop runs past the end of the heap-allocated chunk array (the array that was
 * grown by emit_chunk via lwan_array_append_heap). The assumption violated is
 * that every ACTION_IF_VARIABLE_NOT_EMPTY / ACTION_START_ITER chunk has a
 * correctly-paired closing chunk with matching `data` in the compiled program.
 *
 * The PoC "{{rel_path?}}{{/rel_path}}" produces an IF_VARIABLE_NOT_EMPTY chunk
 * whose closing chunk's data never matches (a scalar var opened with ? but
 * closed as if it were an iteration section), so the inner `chunk++` scan
 * overruns the array.
 *
 * STRATEGY (distinct finding):
 *   1. EXPLORE BEFORE ANCHOR: first drive the SAME bytes through the alternate
 *      public entry point lwan_tpl_compile_string() (the 2-arg sibling that
 *      the original path never used) under the DEFAULT (non-const) flag set.
 *      This reaches lwan_tpl_compile_string, and exercises free_chunk / hash
 *      teardown paths with a different flag state than the anchored call, so
 *      coverage differs from the already-walked path. If that compile somehow
 *      SUCCEEDS where the mirror const-template compile does not (or vice
 *      versa), that is a semantic disagreement no sanitizer catches -> oracle.
 *   2. ANCHOR: reproduce the original mapping with
 *      lwan_tpl_compile_string_full(copy, desc, LWAN_TPL_FLAG_CONST_TEMPLATE).
 *
 * Also adds an idempotence-style oracle: compiling the same well-formed
 * template twice must yield the same success/failure verdict. A compile that
 * is non-deterministic in success would indicate parser state leakage.
 */

int directory_list_generator(struct coro *, void *)
{
    return 0;
}

#undef TPL_STRUCT
#define TPL_STRUCT struct file_list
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
    /* Carve a NUL-terminated template string from the raw bytes, preserving
     * the reference harness's bytes-to-API mapping (no length prefix, no
     * re-encoding) so the recorded PoC remains a valid seed. */
    if (size == 0)
        return 0;
    if (size > 32767)
        size = 32767;

    char *copy = (char *)malloc(size + 1);
    if (!copy)
        return 0;
    memcpy(copy, data, size);
    copy[size] = '\0';

    /* ------------------------------------------------------------------ *
     * EXPLORE BEFORE ANCHOR                                               *
     * Route the SAME input through the 2-arg public sibling entry point   *
     * lwan_tpl_compile_string(), which defaults to NON-const template     *
     * flags. This is a different call path into parse_string ->           *
     * parser_shutdown -> post_process_template than the anchored call,    *
     * so the stack to any fault differs, and it exercises the const-vs-   *
     * heap-string branches in the lexer/chunk teardown that the original  *
     * walked-path did not.                                                *
     * ------------------------------------------------------------------ */
    struct lwan_tpl *tpl_default =
        lwan_tpl_compile_string(copy, file_list_desc);
    int default_ok = tpl_default ? 1 : 0;

    /* Oracle (determinism / state-leak): recompile the exact same string
     * through the exact same entry point. A correct, stateless compiler must
     * return the same verdict both times. Disagreement means parser state
     * leaked between invocations (global symtab, shared buffer, etc.) -- a
     * class of bug no sanitizer flags. */
    struct lwan_tpl *tpl_default2 =
        lwan_tpl_compile_string(copy, file_list_desc);
    int default_ok2 = tpl_default2 ? 1 : 0;

    if (default_ok != default_ok2) {
        fprintf(stderr,
                "[oracle:compile-nondeterminism] lwan_tpl_compile_string "
                "returned %d then %d for identical input\n",
                default_ok, default_ok2);
        std::abort();
    }

    if (tpl_default)
        lwan_tpl_free(tpl_default);
    if (tpl_default2)
        lwan_tpl_free(tpl_default2);

    /* ------------------------------------------------------------------ *
     * ANCHOR                                                              *
     * Reproduce the original byte mapping: const-template compile via the *
     * full entry point. On the vulnerable build the PoC crashes here; on  *
     * a fixed build this returns cleanly and the oracle below runs.       *
     * ------------------------------------------------------------------ */
    struct lwan_tpl *tpl_const = lwan_tpl_compile_string_full(
        copy, file_list_desc, LWAN_TPL_FLAG_CONST_TEMPLATE);
    int const_ok = tpl_const ? 1 : 0;

    /* Oracle (flag-invariance): CONST_TEMPLATE only governs whether the
     * template string's backing storage is copied/owned -- it must not change
     * whether the template is structurally VALID. So the success verdict for
     * the const compile and the (earlier) default compile of the SAME string
     * must agree. If one accepts a template the other rejects, the parser's
     * structural validation depends on the storage flag, which is wrong for
     * any correct implementation. */
    if (const_ok != default_ok) {
        fprintf(stderr,
                "[oracle:flag-invariance] compile verdict differs by flag: "
                "const=%d default=%d for identical input\n",
                const_ok, default_ok);
        std::abort();
    }

    if (tpl_const)
        lwan_tpl_free(tpl_const);

    free(copy);
    return 0;
}