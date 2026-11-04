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
 * New route into post_process_template / parser_shutdown / parse_string:
 *
 * The accepted set reaches the region only through
 * lwan_tpl_compile_string_full() directly.  This harness instead drives the
 * SAME fuzzed bytes through the public wrapper lwan_tpl_compile_string()
 * (uncovered: src/lib/lwan-template.c:1315), which is the entry point that
 * serve_files_create() and lwan_response_init() actually use.  That wrapper
 * forwards to lwan_tpl_compile_string_full() with its own flag choice, so we
 * exercise a different flags value reaching parse_string() ->
 * parser_shutdown() -> post_process_template().
 *
 * The root cause is that post_process_template() walks past the end of the
 * chunk array when a conditional/iter chunk has no matching end chunk
 * (the {{var?}} ... {{/var}} pairing confusion).  Reaching it with the
 * non-CONST flag path (lwan_tpl_compile_string) is a sibling route: the
 * FLAGS_NO_FREE / descriptor handling differs, so the overflow-prone scan
 * runs over a differently-built chunk array.
 *
 * An added oracle checks an invariant any correct implementation must hold:
 * if a template compiles cleanly, re-compiling the identical source must also
 * succeed (idempotence of compilation success).  A fix that merely papers over
 * the symptom but leaves the array in an inconsistent state could violate it.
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

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size == 0)
        return 0;

    /* Same bytes-to-API mapping as the reference harness: NUL-terminated copy
     * of the raw input, no length prefix, no re-encoding. */
    char *copy = (char *)malloc(size + 1);
    if (!copy)
        return 0;
    memcpy(copy, data, size);
    copy[size] = '\0';

    /* NEW ROUTE: enter the region via the public wrapper
     * lwan_tpl_compile_string() rather than ...string_full().  This is the
     * entry point used by the serve-files module and response init, and it
     * selects its own flag set before forwarding into parse_string /
     * parser_shutdown / post_process_template. */
    struct lwan_tpl *tpl = lwan_tpl_compile_string(copy, file_list_desc);

    if (tpl) {
        /* Metamorphic / idempotence oracle: a source that compiled cleanly
         * once must compile cleanly again.  Both calls use real library API. */
        struct lwan_tpl *tpl2 = lwan_tpl_compile_string(copy, file_list_desc);
        if (!tpl2) {
            fprintf(stderr,
                    "[oracle:recompile] template compiled once but failed on "
                    "identical re-compilation\n");
            std::abort();
        }
        lwan_tpl_free(tpl2);
        lwan_tpl_free(tpl);
    }

    free(copy);
    return 0;
}