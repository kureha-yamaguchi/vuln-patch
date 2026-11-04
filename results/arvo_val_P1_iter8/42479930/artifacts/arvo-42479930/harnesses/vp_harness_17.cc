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

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    // Carve the whole fuzz range as the template text (same bytes-to-API
    // mapping as the reference harness: NUL-terminated copy, no re-encoding).
    // This keeps the recorded PoC a valid seed for this harness.
    if (size == 0)
        return 0;
    if (size > 32767)
        size = 32767;

    char *copy = (char *)malloc(size + 1);
    if (!copy)
        return 0;
    memcpy(copy, data, size);
    copy[size] = '\0';

    // H7 / H5 route: drive the SAME template text through the default-flag
    // public wrapper lwan_tpl_compile_string (flags != CONST_TEMPLATE), a
    // distinct option/ownership path into parse_string -> parser_shutdown ->
    // post_process_template that the reference harness never takes. Plain and
    // quoted variable templates that end mid-tag or right after "}}" reach the
    // unterminated-chunk-array region without the "?" construct of the PoC.
    struct lwan_tpl *tpl_a = NULL;
    try {
        tpl_a = lwan_tpl_compile_string(copy, file_list_desc);
    } catch (...) {
        free(copy);
        return 0;
    }

    bool success_a = (tpl_a != NULL);

    if (tpl_a) {
        try {
            lwan_tpl_free(tpl_a);
        } catch (...) {
            free(copy);
            return 0;
        }
        tpl_a = NULL;
    }

    // Metamorphic / determinism oracle: compiling the SAME well-formed text a
    // second time (default flags) must yield the SAME accept/reject verdict.
    // Any correct, deterministic compiler is stable here; a divergence means
    // state leaked across compiles (e.g. a corrupted/unterminated array that
    // was only sometimes walked out of bounds), which no sanitizer reports as
    // a logic fault.
    struct lwan_tpl *tpl_b = NULL;
    try {
        tpl_b = lwan_tpl_compile_string(copy, file_list_desc);
    } catch (...) {
        free(copy);
        return 0;
    }

    bool success_b = (tpl_b != NULL);

    if (tpl_b) {
        try {
            lwan_tpl_free(tpl_b);
        } catch (...) {
            free(copy);
            return 0;
        }
        tpl_b = NULL;
    }

    if (success_a != success_b) {
        fprintf(stderr,
                "[oracle:compile-determinism] same template text produced "
                "different accept/reject verdicts across compiles (%d vs %d)\n",
                (int)success_a, (int)success_b);
        std::abort();
    }

    // Cross-flag-mode oracle: the CONST_TEMPLATE path and the default path
    // differ only in lexeme/chunk ownership, not in whether a template is
    // grammatically valid. If one path accepts a template the other rejects,
    // the difference is in the chunk-array shaping (the same region the known
    // overflow lives in), not in the grammar -- a logic inconsistency a crash
    // sanitizer would miss on the fixed build.
    struct lwan_tpl *tpl_c = NULL;
    try {
        tpl_c = lwan_tpl_compile_string_full(copy, file_list_desc,
                                             LWAN_TPL_FLAG_CONST_TEMPLATE);
    } catch (...) {
        free(copy);
        return 0;
    }

    bool success_c = (tpl_c != NULL);

    if (tpl_c) {
        try {
            lwan_tpl_free(tpl_c);
        } catch (...) {
            free(copy);
            return 0;
        }
        tpl_c = NULL;
    }

    if (success_a != success_c) {
        fprintf(stderr,
                "[oracle:flag-mode-agreement] default vs CONST_TEMPLATE flags "
                "disagree on validity of same template (%d vs %d)\n",
                (int)success_a, (int)success_c);
        std::abort();
    }

    free(copy);
    return success_a ? 1 : 0;
}