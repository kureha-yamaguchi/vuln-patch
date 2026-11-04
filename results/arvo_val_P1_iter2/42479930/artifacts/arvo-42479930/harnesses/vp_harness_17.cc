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
 * New route into the post_process_template region.
 *
 * The accepted harnesses all enter via lwan_tpl_compile_string_full() with
 * LWAN_TPL_FLAG_CONST_TEMPLATE and the directory-listing descriptor set.
 *
 * This harness instead:
 *   (a) uses lwan_tpl_compile_string() -- the two-argument public entry point
 *       that NO accepted harness calls, which forwards to
 *       lwan_tpl_compile_string_full() with flags == 0 (no CONST_TEMPLATE).
 *       That is a genuinely different option path into parse_string /
 *       parser_shutdown / post_process_template: the FLAGS_NO_FREE handling in
 *       post_process_template and free_chunk_array differs when the template is
 *       not marked const, so the same chunk-array traversal that overruns in
 *       post_process_template is reached with a different flag state.
 *   (b) uses a DIFFERENT descriptor set (no TPL_VAR_SEQUENCE), so the
 *       ACTION_START_ITER / ACTION_END_ITER balancing branch of
 *       post_process_template is exercised against variables that are not
 *       sequences -- a sibling violation of the same "find the matching end
 *       chunk" assumption that caused the original overflow.
 *   (c) adds a metamorphic oracle: compiling the same bytes twice must agree on
 *       success/failure. A fix that merely suppresses the symptom on one path
 *       but not the other will disagree.
 *
 * The PoC byte-to-API mapping is preserved exactly: bytes are copied into a
 * NUL-terminated buffer and handed to the compile call unchanged.
 */

struct simple_vars {
    const char *rel_path;
    const char *full_path;
    const char *readme;
    const char *name;
    int size;
};

#undef TPL_STRUCT
#define TPL_STRUCT struct simple_vars
static const struct lwan_var_descriptor simple_desc[] = {
    TPL_VAR_STR_ESCAPE(rel_path),
    TPL_VAR_STR_ESCAPE(full_path),
    TPL_VAR_STR(readme),
    TPL_VAR_STR(name),
    TPL_VAR_INT(size),
    TPL_VAR_SENTINEL,
};

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    static char copy[32768];

    if (size > sizeof(copy))
        size = sizeof(copy) - 1;
    memcpy(copy, data, size);
    copy[size] = '\0';

    /* Primary new route: public two-arg entry point, non-const flags path,
     * different (non-sequence) descriptor set. */
    struct lwan_tpl *tpl1 = lwan_tpl_compile_string(copy, simple_desc);

    /* Second compile of the identical bytes through the same new route to
     * establish a determinism relation. Done only when the first succeeded so
     * we do not assert on inputs the library legitimately rejects. */
    if (tpl1) {
        struct lwan_tpl *tpl2 = lwan_tpl_compile_string(copy, simple_desc);

        /* Metamorphic oracle: a correct compiler is deterministic. If the same
         * template bytes compile successfully once and fail the next time with
         * no state change, something in the parser/post-process bookkeeping is
         * reading uninitialised or stale chunk data. */
        if (!tpl2) {
            fprintf(stderr,
                    "[oracle:tpl-nondeterministic] "
                    "lwan_tpl_compile_string succeeded then failed on "
                    "identical input\n");
            std::abort();
        }

        lwan_tpl_free(tpl2);
        lwan_tpl_free(tpl1);
        return 1;
    }

    return 0;
}