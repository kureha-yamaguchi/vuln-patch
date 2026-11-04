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
 * H2 / H5 harness: drive the SAME fuzzed template text through TWO public
 * compile entry points that run the SAME post_process_template over the SAME
 * chunk-array shape but with DIFFERENT lexeme/flag ownership:
 *
 *   route A (new):  lwan_tpl_compile_string            (default flags)
 *   route B (anchor): lwan_tpl_compile_string_full     (CONST_TEMPLATE)
 *
 * The descriptor carries two string vars (rel_path, readme) plus a negated /
 * nested-capable sequence, so that {{^rel_path?}}, {{rel_path?}}{{readme?}}...
 * and trailing-open conditionals all resolve in the symtab and emit chunks.
 *
 * ORACLE: a correct implementation's verdict (compiles vs rejected) for a
 * given template must NOT depend on the ownership/flag mode, because the
 * malformedness that triggers this bug lives in the chunk-array *shape*
 * (missing ACTION_LAST sentinel / missing matching END chunk), which both
 * modes build identically. If a fix hardened only one flag path, the two
 * verdicts diverge and we report it.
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

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    /* NUL-terminated copy of the fuzz bytes — same bytes-to-API mapping as
     * the reference harness, so the recorded PoC remains a valid seed. */
    static char copy[32768];
    if (size > sizeof(copy) - 1)
        size = sizeof(copy) - 1;
    memcpy(copy, data, size);
    copy[size] = '\0';

    /* Route A (NEW): public wrapper with default (non-const) flags.
     * This drives the fuzzed text through lwan_tpl_compile_string, which no
     * accepted harness has exercised as the primary call, before we touch
     * the anchored entry point. On the fixed build this runs to completion
     * and the fuzzer explores from here. */
    bool compiled_default = false;
    struct lwan_tpl *tpl_a = NULL;
    try {
        tpl_a = lwan_tpl_compile_string(copy, file_list_desc);
    } catch (...) {
        return 0;
    }
    if (tpl_a) {
        compiled_default = true;
        try {
            lwan_tpl_free(tpl_a);
        } catch (...) {
            return 0;
        }
        tpl_a = NULL;
    }

    /* Route B (ANCHOR): CONST_TEMPLATE flag mode. Same text, different
     * lexeme ownership / chunk flags around the same unterminated array. */
    bool compiled_const = false;
    struct lwan_tpl *tpl_b = NULL;
    try {
        tpl_b = lwan_tpl_compile_string_full(copy, file_list_desc,
                                             LWAN_TPL_FLAG_CONST_TEMPLATE);
    } catch (...) {
        return 0;
    }
    if (tpl_b) {
        compiled_const = true;
        try {
            lwan_tpl_free(tpl_b);
        } catch (...) {
            return 0;
        }
        tpl_b = NULL;
    }

    /* ORACLE: the compile verdict must be independent of the flag/ownership
     * mode for the same template text. A fix that hardens post_process_template
     * for only one of the two flag modes (H5) would make these disagree. */
    if (compiled_default != compiled_const) {
        fprintf(stderr,
                "[oracle:tpl-flagmode] compile verdict depends on template "
                "flag mode: default=%d const=%d\n",
                (int)compiled_default, (int)compiled_const);
        std::abort();
    }

    return (compiled_default || compiled_const) ? 1 : 0;
}