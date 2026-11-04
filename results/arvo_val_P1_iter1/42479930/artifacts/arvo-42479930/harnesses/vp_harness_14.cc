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
    /* Carve a NUL-terminated template string from the raw bytes, preserving the
     * reference harness's bytes->API mapping so the recorded PoC stays a valid
     * seed (no length prefix, no re-encoding). */
    if (size == 0)
        return 0;
    if (size > 32767)
        size = 32767;

    char *tmpl = (char *)malloc(size + 1);
    if (!tmpl)
        return 0;
    memcpy(tmpl, data, size);
    tmpl[size] = '\0';

    /* EXPLORE BEFORE ANCHOR, PASS 1:
     * Route the same input through the sibling public entry point
     * lwan_tpl_compile_string() (uncovered). This reaches
     * lwan_tpl_compile_string_full WITHOUT the CONST_TEMPLATE flag, exercising a
     * different FLAGS_NO_FREE / free_chunk path through parser_shutdown ->
     * post_process_template. The stack-to-fault differs from the anchored path. */
    struct lwan_tpl *tpl_a = lwan_tpl_compile_string(tmpl, file_list_desc);
    bool ok_a = (tpl_a != nullptr);
    if (tpl_a)
        lwan_tpl_free(tpl_a);

    /* PASS 2 (metamorphic / determinism oracle):
     * Compile the SAME string again through the same entry point. Template
     * compilation is a pure function of (string, descriptor): it reads no global
     * mutable state. Any correct implementation must return the same
     * success/failure verdict both times. If the forward-scan chunk pairing in
     * post_process_template depends on uninitialized / out-of-bounds chunk data
     * (the root cause), the two verdicts can disagree even when neither run trips
     * ASan -- a symptom no sanitizer reports. */
    struct lwan_tpl *tpl_b = lwan_tpl_compile_string(tmpl, file_list_desc);
    bool ok_b = (tpl_b != nullptr);
    if (tpl_b)
        lwan_tpl_free(tpl_b);

    if (ok_a != ok_b) {
        fprintf(stderr,
                "[oracle:tpl-compile-determinism] same template, differing "
                "compile verdicts: first=%d second=%d\n",
                (int)ok_a, (int)ok_b);
        std::abort();
    }

    /* PASS 3 (ANCHOR):
     * Now drive the exact PoC-shaped path through the original entry point with
     * CONST_TEMPLATE, so the recorded PoC still reaches the known region. On the
     * vulnerable build this reproduces the anchored site after the above
     * exploration has already run and recorded coverage; on a fixed build the
     * whole harness proceeds and the fuzzer explores further. */
    struct lwan_tpl *tpl_c = lwan_tpl_compile_string_full(
        tmpl, file_list_desc, LWAN_TPL_FLAG_CONST_TEMPLATE);
    bool ok_c = (tpl_c != nullptr);
    if (tpl_c)
        lwan_tpl_free(tpl_c);

    /* Cross-mode oracle: the CONST_TEMPLATE flag only affects memory ownership
     * of chunk data, never whether a template is structurally valid. A template
     * that compiles under one flag but is rejected under the other (or vice
     * versa) signals that post-processing's structural validation is entangled
     * with the ownership flags -- again stemming from the unguarded chunk scan. */
    if (ok_a != ok_c) {
        fprintf(stderr,
                "[oracle:tpl-flag-equivalence] compile verdict depends on "
                "CONST_TEMPLATE flag: plain=%d const=%d\n",
                (int)ok_a, (int)ok_c);
        std::abort();
    }

    free(tmpl);
    return 0;
}