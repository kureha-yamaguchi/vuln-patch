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
 * Root cause (per the crash report): post_process_template walks the chunk
 * array scanning forward for a matching END chunk (ACTION_END_IF_VARIABLE_NOT_EMPTY
 * / ACTION_END_ITER) whose data matches the opening chunk. When the template is
 * malformed such that the opening chunk (e.g. {{var?}} -> ACTION_IF_VARIABLE_NOT_EMPTY,
 * or {{#seq}} -> ACTION_START_ITER) never has a genuinely matching close, the
 * forward "chunk++" loop reads past the end of the heap-allocated chunk array
 * before (or instead of) hitting ACTION_LAST, giving a heap-buffer-overflow READ.
 *
 * The PoC "{{rel_path?}}{{/rel_path}}" opens an IF-NOT-EMPTY for a string var and
 * closes with a mismatched iteration close, so the inner scan runs off the array.
 *
 * SIBLING STRATEGY:
 *   - Route the SAME byte shape through BOTH public compile entry points:
 *       lwan_tpl_compile_string (route-in, uncovered) AND
 *       lwan_tpl_compile_string_full (the anchored crash site).
 *     The compile_string wrapper reaches the same region via a DIFFERENT entry
 *     frame — if the unmatched-open scan overruns there too, the stack differs.
 *   - EXPLORE the uncovered route-in BEFORE anchoring, so function coverage is
 *     added even on the vulnerable build before the known crash fires.
 *   - Add an [oracle] metamorphic check: a template string with no section
 *     markers at all ({{ }} or {{# #}} etc.) that compiles successfully must
 *     survive a compile -> free -> recompile round-trip identically. A genuine
 *     correct implementation is deterministic: compiling the same bytes twice
 *     must yield the same success/failure verdict. Divergence => latent state
 *     corruption that no sanitizer reports.
 */

static bool has_section_syntax(const char *s, size_t n)
{
    /* Look for the constructs that drive the forward-scan in post_process. */
    for (size_t i = 0; i + 1 < n; i++) {
        if (s[i] == '{' && s[i + 1] == '{') {
            /* opener char right after {{ */
            if (i + 2 < n) {
                char c = s[i + 2];
                if (c == '#' || c == '/' || c == '^')
                    return true;
            }
            /* trailing '?' before close signals IF_VARIABLE_NOT_EMPTY */
            for (size_t j = i + 2; j + 1 < n; j++) {
                if (s[j] == '}' && s[j + 1] == '}')
                    break;
                if (s[j] == '?')
                    return true;
            }
        }
    }
    return false;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size == 0)
        return 0;

    /* Keep the reference harness's bytes-to-API mapping: NUL-terminated copy. */
    char *copy = static_cast<char *>(malloc(size + 1));
    if (!copy)
        return 0;
    memcpy(copy, data, size);
    copy[size] = '\0';

    /*
     * EXPLORE FIRST: drive the uncovered route-in lwan_tpl_compile_string.
     * On the vulnerable build this may itself overrun inside the same region,
     * but via a different entry frame (different stack than the anchored
     * compile_string_full crash) -> a distinct finding if it faults here.
     */
    struct lwan_tpl *tpl_a =
        lwan_tpl_compile_string(copy, file_list_desc);

    /*
     * Oracle: determinism. Compiling identical bytes twice must agree on the
     * success verdict. If the first compile left latent global/heap state
     * corrupted (the kind of thing a symptom-only fix might hide), a second
     * compile of the same string can disagree.
     */
    struct lwan_tpl *tpl_b =
        lwan_tpl_compile_string(copy, file_list_desc);

    bool ok_a = (tpl_a != nullptr);
    bool ok_b = (tpl_b != nullptr);

    if (ok_a != ok_b) {
        fprintf(stderr,
                "[oracle:compile_determinism] lwan_tpl_compile_string gave "
                "different verdicts for identical input (%d vs %d)\n",
                (int)ok_a, (int)ok_b);
        std::abort();
    }

    if (tpl_a)
        lwan_tpl_free(tpl_a);
    if (tpl_b)
        lwan_tpl_free(tpl_b);

    /*
     * ANCHOR LAST: the recorded PoC reproduces the known crash here. On the
     * vulnerable build this fires; on the fixed build the whole harness runs
     * and the fuzzer explores from the coverage gathered above.
     *
     * Flip CONST vs non-CONST flag based on the input so mutations exercise
     * both free-path shapes through post_process_template / free_chunk_array.
     */
    enum lwan_tpl_flag flags =
        (copy[0] & 1) ? LWAN_TPL_FLAG_CONST_TEMPLATE
                      : (enum lwan_tpl_flag)0;

    struct lwan_tpl *tpl =
        lwan_tpl_compile_string_full(copy, file_list_desc, flags);

    /*
     * Cross-entry consistency oracle: for inputs WITHOUT section syntax, the
     * two public entry points must agree on compilability (compile_string is
     * just compile_string_full with CONST set). Guard on no-section inputs to
     * avoid false positives from the flag difference affecting error handling.
     */
    if (!has_section_syntax(copy, size)) {
        struct lwan_tpl *tpl_c =
            lwan_tpl_compile_string(copy, file_list_desc);
        bool ok_full = (tpl != nullptr);
        bool ok_wrap = (tpl_c != nullptr);
        if (ok_full != ok_wrap) {
            fprintf(stderr,
                    "[oracle:entrypoint_agreement] compile_string_full and "
                    "compile_string disagree on plain template (%d vs %d)\n",
                    (int)ok_full, (int)ok_wrap);
            std::abort();
        }
        if (tpl_c)
            lwan_tpl_free(tpl_c);
    }

    if (tpl)
        lwan_tpl_free(tpl);

    free(copy);
    return 0;
}