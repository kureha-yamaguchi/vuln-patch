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

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    /* Carve a NUL-terminated copy of the fuzz bytes exactly the way the
     * reference harness does (same bytes-to-string mapping), so the recorded
     * PoC remains a valid seed. */
    static char copy[32768];
    if (size >= sizeof(copy))
        size = sizeof(copy) - 1;
    memcpy(copy, data, size);
    copy[size] = '\0';

    /* ROUTE DIVERGENCE (H5): reach lwan_tpl_compile_string_full through the
     * PUBLIC WRAPPER lwan_tpl_compile_string, which uses DEFAULT flags
     * (NOT LWAN_TPL_FLAG_CONST_TEMPLATE). This changes lexeme ownership and
     * the FLAGS_NO_FREE handling around the same unterminated chunk array,
     * exercising the free/cleanup and consumer paths under a different
     * flag regime than any accepted harness.
     *
     * No accepted harness drives the non-const compile into a subsequent
     * CONSUMER walk of the chunk program, so we do that below. */
    struct lwan_tpl *tpl_default = NULL;
    try {
        tpl_default = lwan_tpl_compile_string(copy, file_list_desc);
    } catch (...) {
        return 0;
    }

    /* If the non-const compile SUCCEEDED, the library guarantees a
     * well-formed, ACTION_LAST-terminated chunk program. Force a consumer-side
     * walk of that program via the public apply API: lwan_tpl_apply iterates
     * the compiled chunks until ACTION_LAST and follows cd->chunk pointers set
     * by post_process_template. A program that compiled "successfully" from a
     * malformed array (the root-cause assumption the fix may only have papered
     * over on the compile side) will fault or misbehave here instead. */
    struct lwan_strbuf *out1 = NULL;
    if (tpl_default) {
        struct file_list fl;
        memset(&fl, 0, sizeof(fl));
        fl.full_path = "/";
        fl.rel_path = "rel";
        fl.readme = "readme";
        fl.file_list.generator = directory_list_generator;
        fl.file_list.icon = "i";
        fl.file_list.icon_alt = "ia";
        fl.file_list.name = "n";
        fl.file_list.type = "t";
        fl.file_list.size = 1;
        fl.file_list.unit = "u";
        fl.file_list.zebra_class = "z";

        try {
            out1 = lwan_tpl_apply(tpl_default, &fl);
        } catch (...) {
            if (out1)
                lwan_strbuf_free(out1);
            lwan_tpl_free(tpl_default);
            return 0;
        }
    }

    /* METAMORPHIC ORACLE (idempotence of the compile decision across flag
     * modes). Compiling the SAME string with the const-template flag must make
     * the same success/failure decision: both the const and non-const entry
     * points share parse_string / parser_shutdown / post_process_template, so
     * a string that is accepted by one and rejected by the other reveals that
     * the array-shape acceptance decision depends on flag-only state (lexeme
     * ownership / FLAGS_NO_FREE), which no correct implementation should allow
     * — it is exactly the kind of divergence a symptom-only fix introduces. */
    struct lwan_tpl *tpl_const = NULL;
    try {
        tpl_const = lwan_tpl_compile_string_full(
            copy, file_list_desc, LWAN_TPL_FLAG_CONST_TEMPLATE);
    } catch (...) {
        if (out1)
            lwan_strbuf_free(out1);
        if (tpl_default)
            lwan_tpl_free(tpl_default);
        return 0;
    }

    bool ok_default = (tpl_default != NULL);
    bool ok_const = (tpl_const != NULL);

    if (ok_default != ok_const) {
        fprintf(stderr,
                "[oracle:compile-flag-divergence] non-const compile %s but "
                "const compile %s for identical template text\n",
                ok_default ? "succeeded" : "failed",
                ok_const ? "succeeded" : "failed");
        /* Flush consumer resources before aborting to keep the state clean. */
        fflush(stderr);
        std::abort();
    }

    /* Cleanup: free only what the library handed us ownership of. */
    if (out1)
        lwan_strbuf_free(out1);
    if (tpl_default)
        lwan_tpl_free(tpl_default);
    if (tpl_const)
        lwan_tpl_free(tpl_const);

    return (ok_default || ok_const) ? 1 : 0;
}