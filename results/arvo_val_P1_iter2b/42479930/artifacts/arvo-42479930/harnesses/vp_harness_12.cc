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
    /* Carve a NUL-terminated string from the raw input, same bytes-to-API
     * mapping as the reference harness (whole input is the template string). */
    if (size > 32767)
        size = 32767;

    char *copy = (char *)malloc(size + 1);
    if (!copy)
        return 0;
    memcpy(copy, data, size);
    copy[size] = '\0';

    /* NEW ROUTE: drive the same bytes through lwan_tpl_compile_string, the
     * public entry point that no accepted harness calls. It forwards to
     * lwan_tpl_compile_string_full with the default (zero) flag set rather
     * than LWAN_TPL_FLAG_CONST_TEMPLATE, exercising a different
     * FLAGS_NO_FREE / free_chunk path through post_process_template. */
    struct lwan_tpl *tpl_nonconst =
        lwan_tpl_compile_string(copy, file_list_desc);

    /* Oracle: compiling the same string again (non-const path) must agree on
     * success/failure. A correct compiler is deterministic; a disagreement
     * would reveal state leaking across compilations in the touched region. */
    struct lwan_tpl *tpl_again =
        lwan_tpl_compile_string(copy, file_list_desc);

    if ((tpl_nonconst != nullptr) != (tpl_again != nullptr)) {
        fprintf(stderr,
                "[oracle:compile-determinism] same template string "
                "compiled to differing success states\n");
        std::abort();
    }

    if (tpl_again)
        lwan_tpl_free(tpl_again);

    /* If compilation succeeded, drive the compiled program through
     * lwan_tpl_apply, reaching the render/strbuf path (lwan_strbuf_free)
     * that pure-compile harnesses never touch. */
    if (tpl_nonconst) {
        struct file_list fl;
        memset(&fl, 0, sizeof(fl));
        fl.full_path = "full";
        fl.rel_path = "rel";
        fl.readme = "readme";
        fl.file_list.generator = directory_list_generator;
        fl.file_list.icon = "icon";
        fl.file_list.icon_alt = "alt";
        fl.file_list.name = "name";
        fl.file_list.type = "type";
        fl.file_list.size = 0;
        fl.file_list.unit = "unit";
        fl.file_list.zebra_class = "zebra";

        struct lwan_strbuf *rendered = lwan_tpl_apply(tpl_nonconst, &fl);
        if (rendered)
            lwan_strbuf_free(rendered);

        lwan_tpl_free(tpl_nonconst);
    }

    /* Finally, keep the anchored const-template path alive so the recorded
     * PoC still reaches the known crash site on the vulnerable build. */
    struct lwan_tpl *tpl_const = lwan_tpl_compile_string_full(
        copy, file_list_desc, LWAN_TPL_FLAG_CONST_TEMPLATE);
    if (tpl_const)
        lwan_tpl_free(tpl_const);

    free(copy);
    return 0;
}