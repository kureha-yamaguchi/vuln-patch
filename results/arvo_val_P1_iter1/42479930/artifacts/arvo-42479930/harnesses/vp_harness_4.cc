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
 * ROOT CAUSE (as understood from the crash report):
 *
 * post_process_template walks the chunk array and, for an
 * ACTION_IF_VARIABLE_NOT_EMPTY / ACTION_START_ITER chunk, scans forward
 * with `chunk++` looking for the matching END chunk, stopping only when it
 * finds ACTION_LAST. It assumes the matching END chunk and an ACTION_LAST
 * sentinel are present in the array. When the template emitted an opening
 * chunk whose matching closing chunk never got appended (or whose data
 * pointer doesn't line up), the forward scan reads past the array,
 * producing the heap-buffer-overflow READ at line 1007.
 *
 * The PoC is `{{rel_path?}}{{/rel_path}}` — an "if not empty" open whose
 * close doesn't pair the way post_process expects.
 *
 * SIBLING STRATEGY:
 *  - Route the SAME input shape through the *public* sibling entry point
 *    lwan_tpl_compile_string() (two-arg wrapper) instead of _full(), so
 *    the stack into post_process_template differs (different route-in,
 *    different flags: _full here uses CONST_TEMPLATE, the wrapper does not).
 *  - BEFORE anchoring, exercise lwan_tpl_compile_string() first (the
 *    uncovered route-in), then add an ORACLE: compile the SAME string
 *    twice and require the two compiles to agree on success/failure.
 *    Compilation of an identical, immutable (const) template string must
 *    be deterministic: a correct implementation returns NULL in both runs
 *    or a valid template in both. A disagreement reveals state that leaks
 *    across compiles (e.g. a dangling/over-read chunk array whose contents
 *    depend on heap residue) — a fault no sanitizer flags unless the
 *    specific run happens to touch unmapped memory.
 */

static struct lwan_tpl *compile_via_wrapper(const char *s)
{
    /* public two-arg sibling entry point: lwan-template.c:1315 */
    return lwan_tpl_compile_string(s, file_list_desc);
}

static struct lwan_tpl *compile_via_full(const char *s)
{
    return lwan_tpl_compile_string_full(s, file_list_desc,
                                        LWAN_TPL_FLAG_CONST_TEMPLATE);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    /* Keep the reference harness's bytes-to-API mapping: NUL-terminated
     * copy of the raw input, no length prefix, no re-encoding. */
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

    /* ---- EXPLORE BEFORE ANCHOR ----
     * Drive the uncovered public sibling route-in first. On the fixed
     * build this runs to completion and the fuzzer explores from here.
     * This exercises the non-CONST compile path (different flags) into
     * the same parse_string / parser_shutdown / post_process_template
     * region, giving a distinct stack. */
    struct lwan_tpl *a = compile_via_wrapper(s);

    /* ---- ORACLE: determinism of compiling an identical string ----
     * A second compile of the same immutable source must yield the same
     * success/failure verdict. Divergence => state leaked across the
     * region (over-read residue, cross-run heap dependence) that a
     * sanitizer would miss unless it happened to fault this run. */
    struct lwan_tpl *b = compile_via_wrapper(s);

    bool ok_a = (a != nullptr);
    bool ok_b = (b != nullptr);

    if (ok_a != ok_b) {
        fprintf(stderr,
                "[oracle:tpl-compile-determinism] identical template string "
                "compiled to differing verdicts: first=%s second=%s (len=%zu)\n",
                ok_a ? "ok" : "null", ok_b ? "ok" : "null", n);
        std::abort();
    }

    if (a)
        lwan_tpl_free(a);
    if (b)
        lwan_tpl_free(b);

    /* ---- ANCHOR ----
     * Finally reproduce the known region through the full entry point with
     * CONST_TEMPLATE flags. On the vulnerable build the PoC crashes here;
     * on the fixed build it returns and we have already added the coverage
     * and oracle evidence above. */
    struct lwan_tpl *c = compile_via_full(s);
    if (c)
        lwan_tpl_free(c);

    free(s);
    return 0;
}