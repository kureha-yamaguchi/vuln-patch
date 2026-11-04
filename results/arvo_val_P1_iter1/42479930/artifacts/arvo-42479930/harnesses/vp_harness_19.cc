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
 * Root cause of the original crash (heap-buffer-overflow READ in
 * post_process_template): the post-processing pass walks the chunk array with
 * an inner "chunk++" loop that scans forward from an ACTION_IF_VARIABLE_NOT_EMPTY
 * (or ACTION_START_ITER) chunk looking for the matching END chunk, comparing
 * only chunk->action/chunk->data. If the matching END is missing OR the match
 * criterion is tricked, the inner loop walks past the array (and past the
 * ACTION_LAST sentinel comparison in some mismatch cases) and reads out of
 * bounds. The underlying assumption violated by the PoC is: "every open
 * conditional/iter chunk has a well-formed matching close chunk inside the same
 * array, found before running off the end."
 *
 * This set already walked the original path: compile a template that opens a
 * conditional and closes it in a mismatched way, through
 * lwan_tpl_compile_string_full with the file_list_desc descriptor.
 *
 * To add new evidence we:
 *   (1) EXPLORE BEFORE WE ANCHOR: first drive the SAME bytes through
 *       lwan_tpl_compile_string (the public 2-arg sibling entry point that is
 *       currently uncovered — it routes into the exact same parse_string /
 *       parser_shutdown / post_process_template region but via a different
 *       public API and default flags, so the stack to any fault differs), and
 *       through a DIFFERENT descriptor table (a minimal one with no SEQUENCE
 *       member). Each successful compile is paired with lwan_tpl_free (also
 *       uncovered) so the free_chunk_array / free_chunk / hash_free teardown
 *       paths run.
 *   (2) Add a metamorphic oracle that no sanitizer performs: compiling the
 *       same template string twice (same descriptor, same flags) must agree on
 *       success/failure. If the post-processing pass has nondeterministic /
 *       state-dependent behaviour (e.g. depends on heap layout because it reads
 *       OOB), the two outcomes can disagree — a correct compiler is a pure
 *       function of (string, descriptor, flags). We report [oracle:tpl_determinism].
 *   (3) Then ANCHOR: feed the same bytes to lwan_tpl_compile_string_full with
 *       the full descriptor, reproducing reachability of the region.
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

/* A different, minimal descriptor: only scalar string vars, no SEQUENCE.
 * Same template bytes drive post_process_template down a different variable-
 * resolution branch (ACTION_VARIABLE / IF_VARIABLE_NOT_EMPTY on different
 * descriptors), varying the state that reaches the inner forward-scan loop. */
#undef TPL_STRUCT
#define TPL_STRUCT struct file_list
static const struct lwan_var_descriptor simple_desc[] = {
    TPL_VAR_STR_ESCAPE(rel_path),
    TPL_VAR_STR(full_path),
    TPL_VAR_SENTINEL,
};

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size == 0 || size > 32767)
        return 0;

    char *str = (char *)malloc(size + 1);
    if (!str)
        return 0;
    memcpy(str, data, size);
    str[size] = '\0';

    /* ---- EXPLORE BEFORE ANCHOR ---- */

    /* (A) sibling public entry point: lwan_tpl_compile_string (2-arg, default
     * flags), currently uncovered. Routes into the same region via a different
     * API; any fault here has a distinct stack from the anchored call. */
    struct lwan_tpl *tpl_a = lwan_tpl_compile_string(str, simple_desc);
    if (tpl_a)
        lwan_tpl_free(tpl_a);

    /* (B) metamorphic determinism oracle on the simple descriptor:
     * compilation success must be a pure function of (string, descriptor,
     * flags). Compile twice and compare the boolean outcome. A disagreement
     * indicates state/heap-layout dependence (a symptom of OOB reads feeding
     * control flow) that no sanitizer flags as such. */
    struct lwan_tpl *t1 = lwan_tpl_compile_string_full(
        str, simple_desc, LWAN_TPL_FLAG_CONST_TEMPLATE);
    struct lwan_tpl *t2 = lwan_tpl_compile_string_full(
        str, simple_desc, LWAN_TPL_FLAG_CONST_TEMPLATE);

    bool ok1 = (t1 != nullptr);
    bool ok2 = (t2 != nullptr);
    if (ok1 != ok2) {
        fprintf(stderr,
                "[oracle:tpl_determinism] identical (string,descriptor,flags) "
                "compiled to differing success outcomes: %d vs %d\n",
                (int)ok1, (int)ok2);
        std::abort();
    }

    if (t1)
        lwan_tpl_free(t1);
    if (t2)
        lwan_tpl_free(t2);

    /* ---- ANCHOR: reproduce reachability of the crash region with the full
     * descriptor (the shape the recorded PoC was built for). ---- */
    struct lwan_tpl *tpl = lwan_tpl_compile_string_full(
        str, file_list_desc, LWAN_TPL_FLAG_CONST_TEMPLATE);
    if (tpl)
        lwan_tpl_free(tpl);

    free(str);
    return 0;
}