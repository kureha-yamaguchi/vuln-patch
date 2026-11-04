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
 * H5 route: parser_shutdown reaching post_process_template through a
 * DIFFERENT public entry point than the reference harness.
 *
 * The reference harness and every accepted harness drive the PoC bytes
 * through lwan_tpl_compile_string_full(..., LWAN_TPL_FLAG_CONST_TEMPLATE).
 * This harness instead leads with lwan_tpl_compile_string() -- a distinct
 * public entry point (route-in, not yet exercised by this set as the
 * primary/anchoring call) which forwards to lwan_tpl_compile_string_full
 * with flags == 0, i.e. WITHOUT LWAN_TPL_FLAG_CONST_TEMPLATE.
 *
 * The missing-ACTION_LAST-sentinel root cause in parser_shutdown /
 * post_process_template is independent of the CONST_TEMPLATE flag, so
 * driving the PoC through the flags==0 path exercises parser_shutdown's
 * EOF-without-sentinel gap along a route the fix may not have hardened
 * for the non-const compilation mode (chunk->data equality, FLAGS_NO_FREE
 * clearing and free_chunk_array behaviour all differ with the flag).
 *
 * The PoC byte-to-API mapping is preserved exactly: the fuzz bytes are
 * copied verbatim into a NUL-terminated buffer and passed as `string`.
 */
extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    static char copy[32768];

    if (size > sizeof(copy) - 1)
        size = sizeof(copy) - 1;
    memcpy(copy, data, size);
    copy[size] = '\0';

    /*
     * Primary / anchoring call: the sibling public entry point
     * lwan_tpl_compile_string(), which compiles with flags == 0.
     * Same bytes, same string construction as the reference harness.
     * This is the route this set has NOT walked for the anchor PoC.
     */
    struct lwan_tpl *tpl0 =
        lwan_tpl_compile_string(copy, file_list_desc);

    /*
     * Secondary: the CONST_TEMPLATE path, for comparison.  An
     * ORACLE on compile-mode consistency: a correct compiler must
     * agree on whether a given template is well-formed regardless of
     * the CONST_TEMPLATE storage flag -- that flag only affects chunk
     * ownership/freeing, never the grammar.  If one mode accepts the
     * template and the other rejects it, the sentinel/termination
     * handling diverges between modes, which is exactly the kind of
     * state inconsistency the missing-ACTION_LAST root cause produces.
     */
    struct lwan_tpl *tpl1 =
        lwan_tpl_compile_string_full(copy, file_list_desc,
                                     LWAN_TPL_FLAG_CONST_TEMPLATE);

    bool ok0 = (tpl0 != NULL);
    bool ok1 = (tpl1 != NULL);

    if (ok0 != ok1) {
        fprintf(stderr,
                "[oracle:compile-mode-consistency] flags=0 %s but "
                "CONST_TEMPLATE %s for identical template\n",
                ok0 ? "accepted" : "rejected",
                ok1 ? "accepted" : "rejected");
        std::abort();
    }

    /*
     * If both compiled, apply the flags==0 template so the interpreter
     * walks the chunk array (H3-adjacent execution-stage reach) before
     * teardown, driving the same parsed state deeper.
     */
    if (tpl0) {
        struct lwan_strbuf buf;
        if (lwan_strbuf_init(&buf)) {
            struct file_list vars;
            memset(&vars, 0, sizeof(vars));
            vars.full_path = "";
            vars.rel_path = "";
            vars.readme = "";
            vars.file_list.generator = directory_list_generator;
            vars.file_list.icon = "";
            vars.file_list.icon_alt = "";
            vars.file_list.name = "";
            vars.file_list.type = "";
            vars.file_list.unit = "";
            vars.file_list.zebra_class = "";
            lwan_tpl_apply_with_buffer(tpl0, &buf, &vars);
            lwan_strbuf_free(&buf);
        }
    }

    if (tpl0)
        lwan_tpl_free(tpl0);
    if (tpl1)
        lwan_tpl_free(tpl1);

    return (tpl0 || tpl1) ? 1 : 0;
}