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
 * New route into post_process_template:
 *
 * Prior accepted harnesses all compiled through file_list_desc, whose first
 * real variables are TPL_VAR_STR_ESCAPE strings, so the parsed chunk stream
 * lands in the ACTION_IF_VARIABLE_NOT_EMPTY branch of post_process_template
 * (the branch the recorded PoC drives).
 *
 * Here we use DIFFERENT descriptor tables whose leading variables are of
 * non-string kinds (TPL_VAR_INT) and a bare sequence, so the same fuzzed
 * bytes are re-interpreted against a different symbol table and steer
 * post_process_template's ACTION_VARIABLE descriptor-validation branch
 * ("Variable must be string to be escaped" / "Invalid variable descriptor")
 * and the ACTION_START_ITER / ACTION_END_ITER index-matching branch.
 *
 * We drive the input through BOTH public entry points:
 *   - lwan_tpl_compile_string        (2-arg, DEFAULT flags, not previously
 *                                      exercised on this route)
 *   - lwan_tpl_compile_string_full   (with CONST flag, matching the PoC's
 *                                      byte-to-API mapping)
 * and add a metamorphic oracle: the same bytes + same descriptor must give
 * the same compile outcome regardless of which public wrapper was used
 * (lwan_tpl_compile_string is defined as compile_string_full with default
 * flags, so a const-only difference in acceptance is a real inconsistency).
 */

struct int_rec {
    int count;
    int size;
    struct {
        coro_function_t generator;
        const char *name;
        int value;
    } items;
};

static int int_rec_generator(struct coro *, void *)
{
    return 0;
}

#undef TPL_STRUCT
#define TPL_STRUCT struct int_rec
static const struct lwan_var_descriptor int_rec_desc[] = {
    TPL_VAR_INT(count),
    TPL_VAR_INT(size),
    TPL_VAR_SEQUENCE(items,
                     int_rec_generator,
                     ((const struct lwan_var_descriptor[]){
                         TPL_VAR_STR(items.name),
                         TPL_VAR_INT(items.value),
                         TPL_VAR_SENTINEL,
                     })),
    TPL_VAR_SENTINEL,
};

/* A second, string-first table so sequence/escape resolution differs. */
struct str_rec {
    const char *rel_path;
    const char *full_path;
    int n;
};

#undef TPL_STRUCT
#define TPL_STRUCT struct str_rec
static const struct lwan_var_descriptor str_rec_desc[] = {
    TPL_VAR_STR(rel_path),
    TPL_VAR_STR(full_path),
    TPL_VAR_INT(n),
    TPL_VAR_SENTINEL,
};

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    /* Keep the reference harness's byte-to-API mapping exactly: copy bytes
     * into a NUL-terminated buffer, no prefix consumed, no re-encoding. */
    static char copy[32768];
    size_t n = size;
    if (n > sizeof(copy) - 1)
        n = sizeof(copy) - 1;
    memcpy(copy, data, n);
    copy[n] = '\0';

    /* Pick the descriptor table using a single bit that does NOT consume the
     * template bytes themselves, so the PoC payload is delivered intact to the
     * API regardless of which table the mutator selects. We derive the bit
     * from the trailing byte, leaving the leading bytes (the "{{...}}"
     * template) untouched. */
    const struct lwan_var_descriptor *desc = int_rec_desc;
    if (n > 0 && (copy[n - 1] & 1))
        desc = str_rec_desc;

    /* Route 1: 2-arg public entry point (default flags) -- a wrapper no
     * accepted harness has driven on this descriptor set. This reaches
     * parse_string -> parser_shutdown -> post_process_template through the
     * ACTION_VARIABLE descriptor-validation branch for non-string vars. */
    struct lwan_tpl *tpl_default =
        lwan_tpl_compile_string(copy, desc);
    bool ok_default = (tpl_default != nullptr);
    if (tpl_default)
        lwan_tpl_free(tpl_default);

    /* Route 2: full entry point with CONST flag on the SAME bytes/descriptor,
     * matching the PoC's original mapping. */
    struct lwan_tpl *tpl_const =
        lwan_tpl_compile_string_full(copy, desc, LWAN_TPL_FLAG_CONST_TEMPLATE);
    bool ok_const = (tpl_const != nullptr);
    if (tpl_const)
        lwan_tpl_free(tpl_const);

    /* Metamorphic oracle: lwan_tpl_compile_string is documented/implemented
     * as compile_string_full(..., DEFAULT). The only difference between our
     * two calls is the CONST_TEMPLATE flag, which governs how template text
     * is stored, NOT whether a template is grammatically/semantically valid.
     * A correct compiler must therefore accept/reject the SAME template under
     * both flags. A divergence means one flag path mishandles chunk/descriptor
     * state that the other doesn't -- exactly the kind of state the
     * post_process_template fix touches. */
    if (ok_default != ok_const) {
        fprintf(stderr,
                "[oracle:tpl-flag-acceptance] compile outcome differs by "
                "CONST flag: default=%d const=%d\n",
                (int)ok_default, (int)ok_const);
        std::abort();
    }

    return (ok_default || ok_const) ? 1 : 0;
}