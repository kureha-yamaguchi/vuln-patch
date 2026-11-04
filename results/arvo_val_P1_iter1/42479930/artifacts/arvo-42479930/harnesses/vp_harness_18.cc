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
 * Root cause under study (lwan-template.c:1007, post_process_template):
 *
 *   When an ACTION_IF_VARIABLE_NOT_EMPTY chunk is emitted ({{var?}}) the
 *   post-processing loop walks forward with `chunk++` looking for the matching
 *   ACTION_END_IF_VARIABLE_NOT_EMPTY ({{/var}}) whose ->data equals that of the
 *   opening chunk.  The loop's ONLY stop guard is ACTION_LAST.  The PoC
 *   "{{rel_path?}}{{/rel_path}}" produces an opening chunk whose matching close
 *   does NOT compare equal (the emitted chunk for the close carries a different
 *   data pointer than the open), so the scan runs past ACTION_LAST into memory
 *   it never allocated -> heap-buffer-overflow READ of chunk->action.
 *
 *   The same unbounded forward scan exists for ACTION_START_ITER / ACTION_END_ITER
 *   ({{#var}} ... {{/var}}) just below it.  Both share one invariant: for every
 *   opening section chunk there must exist a later closing chunk whose data
 *   matches, BEFORE the ACTION_LAST sentinel.  Any template that lexes/parses
 *   into chunks violating that pairing is a sibling.
 *
 * Strategy here (distinct from the already-walked path):
 *
 *   1) EXPLORE FIRST, through a DIFFERENT public entry point:
 *      lwan_tpl_compile_string() — the simpler sibling API that forwards to
 *      lwan_tpl_compile_string_full() with a different flag (NOT
 *      LWAN_TPL_FLAG_CONST_TEMPLATE).  This changes the FLAGS_NO_FREE handling
 *      and the free path, so the stack / state into post_process_template and
 *      the subsequent lwan_tpl_free differ from the reference harness.
 *
 *   2) Add a tagged metamorphic oracle that NO sanitizer performs:
 *      compilation of a template must be DETERMINISTIC.  Compiling the exact
 *      same byte string twice, through the same entry point, must yield the
 *      same success/failure verdict.  A fix that papers over the overflow by
 *      e.g. truncating or mis-pairing chunks non-deterministically would be
 *      caught here even if it no longer crashes.
 *
 *   3) Only THEN anchor on the original full API so the PoC still reproduces.
 */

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

extern "C" int directory_list_generator(struct coro *, void *)
{
    return 0;
}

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
    /* Keep the reference harness's bytes-to-API mapping: raw bytes become a
     * NUL-terminated template string, no length prefix, no re-encoding. */
    if (size > 32767)
        size = 32767;

    char *tmpl = static_cast<char *>(malloc(size + 1));
    if (!tmpl)
        return 0;
    memcpy(tmpl, data, size);
    tmpl[size] = '\0';

    /* --- EXPLORE BEFORE ANCHOR -------------------------------------------- *
     * Drive the SAME input through lwan_tpl_compile_string(), the sibling
     * entry point the reference harness never calls.  This reaches
     * lwan_tpl_compile_string_full() with different flags (no CONST_TEMPLATE),
     * giving post_process_template a differently-flagged chunk array and
     * lwan_tpl_free a different free path — a distinct stack into the region. */
    struct lwan_tpl *tpl_a =
        lwan_tpl_compile_string(tmpl, file_list_desc);

    /* --- METAMORPHIC ORACLE ---------------------------------------------- *
     * Compilation must be deterministic for identical input through the same
     * entry point.  Recompile and compare the success verdict.  No sanitizer
     * checks this; a fix that made pairing/truncation input-order dependent
     * would diverge here. */
    struct lwan_tpl *tpl_b =
        lwan_tpl_compile_string(tmpl, file_list_desc);

    bool ok_a = (tpl_a != nullptr);
    bool ok_b = (tpl_b != nullptr);

    if (ok_a != ok_b) {
        fprintf(stderr,
                "[oracle:tpl_compile_nondeterministic] "
                "same template compiled to differing verdicts: %d vs %d\n",
                (int)ok_a, (int)ok_b);
        std::abort();
    }

    if (tpl_a)
        lwan_tpl_free(tpl_a);
    if (tpl_b)
        lwan_tpl_free(tpl_b);

    /* --- ANCHOR ----------------------------------------------------------- *
     * Now reproduce the original call shape so the recorded PoC still drives
     * the known region.  On a fixed build this runs to completion and the
     * fuzzer keeps exploring from the coverage opened above. */
    struct lwan_tpl *tpl_c =
        lwan_tpl_compile_string_full(tmpl, file_list_desc,
                                     LWAN_TPL_FLAG_CONST_TEMPLATE);

    /* Cross-mode oracle: a template that the CONST_TEMPLATE path accepts and
     * the plain path rejects (or vice versa) with identical descriptors is a
     * semantic disagreement no sanitizer flags.  The flag only affects storage
     * ownership, not whether the grammar is valid, so verdicts must agree. */
    bool ok_c = (tpl_c != nullptr);
    if (ok_c != ok_a) {
        fprintf(stderr,
                "[oracle:tpl_flag_verdict_mismatch] "
                "compile verdict depends on CONST_TEMPLATE flag: "
                "const=%d plain=%d\n",
                (int)ok_c, (int)ok_a);
        std::abort();
    }

    if (tpl_c)
        lwan_tpl_free(tpl_c);

    free(tmpl);
    return 0;
}