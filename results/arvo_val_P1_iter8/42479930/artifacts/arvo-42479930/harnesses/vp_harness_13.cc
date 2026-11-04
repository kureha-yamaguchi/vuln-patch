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
    /* Carve the template text exactly as the reference harness does: the raw
     * fuzz bytes become a NUL-terminated copy, preserving the PoC's
     * bytes-to-API mapping. No length prefix, no re-encoding. */
    static char copy[32768];

    if (size > sizeof(copy) - 1)
        size = sizeof(copy) - 1;
    memcpy(copy, data, size);
    copy[size] = '\0';

    /* Keep a second identical copy: lwan_tpl_compile_string reads from the
     * string, and CONST_TEMPLATE mode may retain pointers into it, so we feed
     * the two wrappers independent buffers to avoid cross-contamination. */
    static char copy2[32768];
    memcpy(copy2, copy, size + 1);

    struct lwan_tpl *tpl_nonconst = NULL;
    struct lwan_tpl *tpl_const = NULL;

    /* NEW ROUTE: public wrapper lwan_tpl_compile_string uses default (non
     * CONST_TEMPLATE) flags. This drives the same parser / parser_shutdown /
     * post_process_template walk off the unterminated chunk array, but with a
     * different lexeme-ownership and chunk-flag / free regime (H5-shaped) than
     * the anchored const path. This is a project function no accepted harness
     * drives as its primary route. */
    try {
        tpl_nonconst = lwan_tpl_compile_string(copy, file_list_desc);
    } catch (...) {
        return 0;
    }

    /* ANCHOR: the exact call the reference harness and the recorded PoC were
     * shaped for. Reaching post_process_template along this path reproduces
     * the known region; on the fixed build it is gone and the oracle below
     * can run on both results. */
    try {
        tpl_const = lwan_tpl_compile_string_full(copy2, file_list_desc,
                                                 LWAN_TPL_FLAG_CONST_TEMPLATE);
    } catch (...) {
        if (tpl_nonconst)
            lwan_tpl_free(tpl_nonconst);
        return 0;
    }

    /* METAMORPHIC ORACLE: the two wrappers differ only in the
     * CONST_TEMPLATE ownership flag, which governs how lexeme/chunk data is
     * owned and freed -- it does NOT change the template grammar or which
     * inputs are accepted. Any correct implementation must therefore agree on
     * whether a given template string compiles. A divergence means one flag
     * mode walks the chunk array differently (e.g. the unterminated-array
     * assumption only manifests, or only gets papered over, in one mode),
     * which is exactly the class of defect this set hunts. */
    bool const_ok = (tpl_const != NULL);
    bool nonconst_ok = (tpl_nonconst != NULL);

    if (const_ok != nonconst_ok) {
        fprintf(stderr,
                "[oracle:compile-flag-parity] compile acceptance diverged by "
                "template-ownership flag: const=%d nonconst=%d for %zu-byte "
                "template\n",
                (int)const_ok, (int)nonconst_ok, size);
        std::abort();
    }

    /* Clean up only what the library handed back to us. We never drive
     * lwan_tpl_apply here: that path switches into coroutine / sequence
     * generator state that this harness cannot legitimately initialise, and
     * doing so produces harness-fault SEGVs unrelated to the chunk-array
     * root cause. Compilation alone already drives parse_string ->
     * parser_shutdown -> post_process_template, which is the region of
     * interest. */
    if (tpl_const)
        lwan_tpl_free(tpl_const);
    if (tpl_nonconst)
        lwan_tpl_free(tpl_nonconst);

    return (const_ok || nonconst_ok) ? 1 : 0;
}