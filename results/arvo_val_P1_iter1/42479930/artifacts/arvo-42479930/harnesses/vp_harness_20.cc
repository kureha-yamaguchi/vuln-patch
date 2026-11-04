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
 * Root cause under study:
 *   post_process_template() walks the chunk array looking for the END chunk
 *   that matches a START chunk (ACTION_IF_VARIABLE_NOT_EMPTY / ACTION_START_ITER).
 *   It advances `chunk++` past the array end relying on an ACTION_LAST sentinel
 *   and on well-formed START/END pairing. When the parser emits a START chunk
 *   whose matching END chunk is never produced with a matching `data` pointer
 *   (e.g. the "{{var?}}...{{/var}}" negate-empty construct where the two
 *   descriptors don't line up), the inner loop runs off the heap array and
 *   reads chunk->action past the allocation -> heap-buffer-overflow READ 4.
 *
 * The already-covered path drives this through the generic
 * lwan_tpl_compile_string_full() call with the escape-capable descriptor.
 *
 * This harness diverges:
 *   - It routes the SAME input bytes through the sibling public entry point
 *     lwan_tpl_compile_string() (which forwards with LWAN_TPL_FLAG_CONST_TEMPLATE
 *     cleared -> a different template_flags value threaded into parser state and
 *     thus a different post_process / free_chunk path on failure).
 *   - It uses a DIFFERENT descriptor table (one that mixes a non-string,
 *     non-escapable INT variable and a SEQUENCE with a mismatched inner
 *     descriptor set) so the ACTION_VARIABLE / ACTION_START_ITER branches in
 *     post_process_template take different sub-branches than the reference.
 *   - It adds a tagged metamorphic oracle: compiling the same template string
 *     twice must succeed-or-fail identically (compilation is a pure function of
 *     (string, descriptor, flags)); a divergence indicates state leaking across
 *     calls -- a bug no sanitizer reports.
 */

static int seq_generator(struct coro *, void *)
{
    return 0;
}

/* Descriptor A: all string/escape vars + a sequence whose inner set has
 * a non-string INT first -- exercises the ACTION_VARIABLE string/escape and
 * ACTION_START_ITER branches of post_process_template differently from the
 * reference harness. */
struct rec_a {
    const char *full_path;
    const char *rel_path;
    const char *readme;
    struct {
        coro_function_t generator;
        int size;
        const char *name;
        const char *unit;
    } file_list;
};

#undef TPL_STRUCT
#define TPL_STRUCT struct rec_a
static const struct lwan_var_descriptor desc_a[] = {
    TPL_VAR_STR_ESCAPE(full_path),
    TPL_VAR_STR_ESCAPE(rel_path),
    TPL_VAR_STR_ESCAPE(readme),
    TPL_VAR_SEQUENCE(file_list,
                     seq_generator,
                     ((const struct lwan_var_descriptor[]){
                         TPL_VAR_INT(file_list.size),
                         TPL_VAR_STR(file_list.name),
                         TPL_VAR_STR(file_list.unit),
                         TPL_VAR_SENTINEL,
                     })),
    TPL_VAR_SENTINEL,
};

/* Descriptor B: a plain non-escapable variable set -- so the same "rel_path"
 * token resolves (or fails to resolve) against a different descriptor and the
 * escape branch of post_process_template is reached with a non-string var. */
struct rec_b {
    int rel_path;          /* INT where template expects a string -> escape error path */
    const char *full_path;
    const char *readme;
};

#undef TPL_STRUCT
#define TPL_STRUCT struct rec_b
static const struct lwan_var_descriptor desc_b[] = {
    TPL_VAR_INT(rel_path),
    TPL_VAR_STR(full_path),
    TPL_VAR_STR(readme),
    TPL_VAR_SENTINEL,
};

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    /* Same bytes-to-API mapping as the reference harness: NUL-terminated copy,
     * no length prefix, no re-encoding. The recorded PoC stays a valid seed. */
    if (size == 0)
        return 0;

    size_t n = size;
    if (n > 32767)
        n = 32767;

    char *s = (char *)malloc(n + 1);
    if (!s)
        return 0;
    memcpy(s, data, n);
    s[n] = '\0';

    /* EXPLORE BEFORE ANCHOR #1:
     * Drive the input through the sibling descriptor B via the generic entry.
     * This reaches post_process_template's ACTION_VARIABLE escape/invalid
     * branch with a non-string descriptor -- a different sub-path. */
    struct lwan_tpl *tb = lwan_tpl_compile_string_full(
        s, desc_b, LWAN_TPL_FLAG_CONST_TEMPLATE);
    bool ok_b = (tb != nullptr);
    if (tb)
        lwan_tpl_free(tb);

    /* EXPLORE BEFORE ANCHOR #2:
     * Metamorphic oracle on the sibling public entry lwan_tpl_compile_string()
     * (no CONST flag). Compilation must be deterministic for fixed inputs:
     * two successive compiles of the same string+descriptor must agree on
     * success/failure. A mismatch means state leaked between calls -- a logic
     * bug no sanitizer would catch. */
    struct lwan_tpl *t1 = lwan_tpl_compile_string(s, desc_a);
    bool ok1 = (t1 != nullptr);
    if (t1)
        lwan_tpl_free(t1);

    struct lwan_tpl *t2 = lwan_tpl_compile_string(s, desc_a);
    bool ok2 = (t2 != nullptr);
    if (t2)
        lwan_tpl_free(t2);

    if (ok1 != ok2) {
        fprintf(stderr,
                "[oracle:compile_determinism] lwan_tpl_compile_string gave "
                "divergent results for identical input (%d vs %d)\n",
                (int)ok1, (int)ok2);
        std::abort();
    }

    /* Cross-check: the generic entry with CONST flag and the convenience entry
     * without it should agree on whether this template is well-formed for the
     * SAME descriptor. Use desc_a for both so the only difference is the flag. */
    struct lwan_tpl *tc = lwan_tpl_compile_string_full(
        s, desc_a, LWAN_TPL_FLAG_CONST_TEMPLATE);
    bool ok_c = (tc != nullptr);
    if (tc)
        lwan_tpl_free(tc);

    struct lwan_tpl *td = lwan_tpl_compile_string(s, desc_a);
    bool ok_d = (td != nullptr);
    if (td)
        lwan_tpl_free(td);

    if (ok_c != ok_d) {
        fprintf(stderr,
                "[oracle:flag_consistency] CONST vs non-CONST compile disagree "
                "on well-formedness for same descriptor (%d vs %d)\n",
                (int)ok_c, (int)ok_d);
        std::abort();
    }

    (void)ok_b;
    free(s);
    return 0;
}