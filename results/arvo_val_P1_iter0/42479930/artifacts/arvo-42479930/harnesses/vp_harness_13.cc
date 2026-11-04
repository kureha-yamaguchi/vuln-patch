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

/* Compile through the public two-arg entry point (lwan_tpl_compile_string),
 * which is NOT exercised by the reference harness and drives the SAME
 * parse_string -> parser_shutdown -> post_process_template region with a
 * DIFFERENT flag set (no LWAN_TPL_FLAG_CONST_TEMPLATE). This changes the
 * FLAGS_NO_FREE handling inside post_process_template and free_chunk_array,
 * so the stack to any fault in the chunk-fixup loop differs from the
 * already-recorded CONST_TEMPLATE path. */
extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size == 0 || size > 32768)
        return 0;

    char *copy = (char *)malloc(size + 1);
    if (!copy)
        return 0;
    memcpy(copy, data, size);
    copy[size] = '\0';

    /* Primary route: the uncovered public two-arg API. Different flags path
     * into post_process_template than the reference harness. */
    struct lwan_tpl *tpl1 =
        lwan_tpl_compile_string(copy, file_list_desc);

    /* Metamorphic oracle: compiling the exact same NUL-terminated source
     * twice with the same descriptor and flags must yield the same
     * success/failure verdict for any correct implementation. The template
     * compiler is a pure function of (string, descriptor, flags); if the
     * first compile mutates shared state (e.g. the static descriptor arrays,
     * global symtab leakage) such that a second identical compile disagrees,
     * that is a real defect no sanitizer flags. */
    struct lwan_tpl *tpl2 =
        lwan_tpl_compile_string(copy, file_list_desc);

    bool ok1 = (tpl1 != nullptr);
    bool ok2 = (tpl2 != nullptr);

    if (ok1 != ok2) {
        fprintf(stderr,
                "[oracle:compile-determinism] identical template source "
                "compiled to differing success verdicts (%d vs %d)\n",
                (int)ok1, (int)ok2);
        std::abort();
    }

    if (tpl1)
        lwan_tpl_free(tpl1);
    if (tpl2)
        lwan_tpl_free(tpl2);

    /* Cross-entry oracle: the full-flags entry point must agree with the
     * two-arg entry point on whether the SAME source is acceptable. The
     * two-arg form is documented as the default-flags wrapper of the full
     * form; LWAN_TPL_FLAG_CONST_TEMPLATE only governs string ownership, not
     * grammatical validity. A divergence here means one path's chunk-fixup
     * accepted a structure the other rejected -- a sibling of the
     * post_process_template invariant violation. */
    struct lwan_tpl *tpl3 =
        lwan_tpl_compile_string_full(copy, file_list_desc,
                                     LWAN_TPL_FLAG_CONST_TEMPLATE);
    bool ok3 = (tpl3 != nullptr);

    if (ok1 != ok3) {
        fprintf(stderr,
                "[oracle:flag-equivalence] same source accepted by one "
                "compile-flag mode but rejected by the other (two-arg=%d, "
                "const-template=%d)\n",
                (int)ok1, (int)ok3);
        std::abort();
    }

    if (tpl3)
        lwan_tpl_free(tpl3);

    free(copy);
    return 0;
}