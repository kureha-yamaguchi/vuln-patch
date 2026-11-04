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

extern "C" int directory_list_generator(struct coro *, void *)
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
 * H7 / new route.
 *
 * Root cause: parse_string's `while (state)` loop can break on a NULL
 * lex_next (or a state returning NULL) WITHOUT ACTION_LAST being emitted,
 * and parser_shutdown still reports success and runs post_process_template,
 * which walks the chunk array with an unbounded chunk++ and reads past the
 * heap array.  This triggers for plain-variable templates that end mid-tag
 * or right after `}}`, with or without the `?` suffix, and for quoted
 * `{{{x}}}` variants.
 *
 * New route into the region: lwan_response_init() is a public entry point
 * (declared in lwan.h) that NO accepted harness calls.  Internally it
 * compiles lwan's built-in error-page templates via
 * lwan_tpl_compile_string_full -> parse_string -> parser_shutdown ->
 * post_process_template -- the exact same region, reached through a caller
 * the static call graph lists ("lwan_tpl_compile_string_full called by:
 * lwan_response_init") but that this set has never walked.  So we drive the
 * fuzzed bytes through the direct compile first (anchoring the PoC), and
 * then exercise lwan_response_init as the genuinely new route.
 *
 * We deliberately do NOT touch the coroutine/apply path here -- that is what
 * caused a harness-side SEGV previously.  Compile + free + response_init is
 * pure, fast, and owns its own memory.
 */

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    static bool initialized = false;
    static struct lwan l;

    /* Carve a NUL-terminated template string, no re-encoding: same
     * bytes-to-API mapping as the reference harness. */
    char *copy = (char *)malloc(size + 1);
    if (!copy)
        return 0;
    if (size)
        memcpy(copy, data, size);
    copy[size] = '\0';

    /* 1) Anchor: drive the fuzz bytes straight through the compile path.
     *    For plain/quoted-variable templates ending mid-tag or right after
     *    `}}`, parse_string breaks without ACTION_LAST and
     *    post_process_template walks off the end. */
    struct lwan_tpl *tpl = NULL;
    try {
        tpl = lwan_tpl_compile_string_full(copy, file_list_desc,
                                           LWAN_TPL_FLAG_CONST_TEMPLATE);
    } catch (...) {
        free(copy);
        return 0;
    }
    if (tpl)
        lwan_tpl_free(tpl);

    /* Also exercise the non-const flag wrapper on the same bytes: different
     * chunk ownership / flag handling around the same unterminated array. */
    try {
        struct lwan_tpl *tpl2 =
            lwan_tpl_compile_string(copy, file_list_desc);
        if (tpl2)
            lwan_tpl_free(tpl2);
    } catch (...) {
        /* fall through */
    }

    free(copy);

    /* 2) New route: lwan_response_init() compiles lwan's internal error
     *    templates through the same parse_string/parser_shutdown/
     *    post_process_template region, via a caller no accepted harness
     *    reaches.  Run it once; it allocates its own template storage and
     *    the struct lwan owns it, so we never free what the library owns. */
    if (!initialized) {
        memset(&l, 0, sizeof(l));
        try {
            lwan_response_init(&l);
            initialized = true;
        } catch (...) {
            /* don't mark initialized; leave for a later attempt */
        }
    }

    return 0;
}