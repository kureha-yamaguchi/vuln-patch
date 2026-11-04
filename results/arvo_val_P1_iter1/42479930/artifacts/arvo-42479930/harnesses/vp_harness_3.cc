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
 * Root cause of the reported bug: post_process_template() walks the chunk
 * array scanning forward from an ACTION_IF_VARIABLE_NOT_EMPTY /
 * ACTION_START_ITER chunk looking for a matching end chunk. When the template
 * produces an unbalanced / malformed chunk stream, the forward scan reads
 * chunk->action past the end of the heap-allocated chunk array (the array
 * sized by lwan_array_append_heap in emit_chunk). The vulnerable loop trusts
 * that a matching terminator with the same ->data exists before ACTION_LAST,
 * but the ACTION_LAST guard is reached via chunk++ off the array in the
 * degenerate case.
 *
 * This harness explores SIBLING paths into that same region:
 *   - It reaches post_process_template via the public lwan_tpl_compile_string
 *     entry point (distinct route-in from the reference harness's
 *     lwan_tpl_compile_string_full) using the DEFAULT flags, so the stack
 *     leading to the fault differs from the already-found crash.
 *   - Before anchoring, it also drives the full-flavoured API and a second
 *     compile of a transformed-but-equivalent input, exercising lwan_tpl_free,
 *     free_chunk_array, symtab_pop, hash_free along the way.
 *   - It adds a metamorphic oracle: compiling the same template twice (once
 *     via lwan_tpl_compile_string, once via lwan_tpl_compile_string_full with
 *     CONST flag) must agree on success/failure. A correct parser is
 *     deterministic: the same bytes must not sometimes compile and sometimes
 *     not. A discrepancy exposes a post_process_template state inconsistency
 *     that no sanitizer would catch.
 */

static char *dup_nul(const uint8_t *data, size_t size)
{
    char *s = (char *)malloc(size + 1);
    if (!s)
        return nullptr;
    if (size)
        memcpy(s, data, size);
    s[size] = '\0';
    return s;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size > 32767)
        size = 32767;

    char *tmpl = dup_nul(data, size);
    if (!tmpl)
        return 0;

    /*
     * EXPLORE BEFORE ANCHOR #1:
     * Compile through the public wrapper lwan_tpl_compile_string, which
     * forwards to lwan_tpl_compile_string_full with the DEFAULT (0) flags
     * rather than LWAN_TPL_FLAG_CONST_TEMPLATE. This is a distinct route-in
     * that the reference harness never takes; the CONST flag path and the
     * default path diverge in how chunks' FLAGS_NO_FREE is set, so
     * post_process_template is reached in a different internal state.
     */
    struct lwan_tpl *tpl_default =
        lwan_tpl_compile_string(tmpl, file_list_desc);
    bool ok_default = tpl_default != nullptr;
    if (tpl_default)
        lwan_tpl_free(tpl_default);

    /*
     * ANCHOR:
     * Compile through the full entry point with CONST flag, same bytes.
     * On the vulnerable build the recorded PoC faults here (or already faulted
     * above along the default path). On the fixed build both complete.
     */
    struct lwan_tpl *tpl_const = lwan_tpl_compile_string_full(
        tmpl, file_list_desc, LWAN_TPL_FLAG_CONST_TEMPLATE);
    bool ok_const = tpl_const != nullptr;
    if (tpl_const)
        lwan_tpl_free(tpl_const);

    /*
     * METAMORPHIC ORACLE:
     * The two compiles see identical input bytes and an identical descriptor.
     * The only difference is a template flag that controls memory ownership,
     * not grammar validity. Therefore a correct, deterministic parser must
     * reach the SAME accept/reject verdict in both. If one accepts and the
     * other rejects, post_process_template (or the chunk bookkeeping feeding
     * it) made a decision that depends on the free-flag state rather than on
     * the template's structure — the exact class of inconsistency underlying
     * the reported overflow.
     */
    if (ok_default != ok_const) {
        fprintf(stderr,
                "[oracle:tpl-flag-determinism] compile verdict depends on "
                "LWAN_TPL_FLAG_CONST_TEMPLATE: default=%d const=%d\n",
                (int)ok_default, (int)ok_const);
        std::abort();
    }

    free(tmpl);
    return 0;
}