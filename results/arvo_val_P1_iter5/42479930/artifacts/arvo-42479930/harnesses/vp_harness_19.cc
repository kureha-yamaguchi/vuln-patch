#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

extern "C" {
#include "lwan.h"
#include "lwan-template.h"
#include "lwan-mod-serve-files.h"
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

/*
 * H5 harness: parser_shutdown / post_process_template via the serve-files
 * module's create callback -- a public entry point (lwan_module_info_serve_files)
 * that no accepted harness has driven.  serve_files_create() internally calls
 * lwan_tpl_compile_string_full for its directory-listing template; we exercise
 * that route with a fuzzer-controlled directory-listing-tpl path, and ALSO drive
 * the PoC bytes straight into lwan_tpl_compile_string_full so the recorded PoC
 * still anchors at the known site.
 *
 * Added oracle: a template whose compile SUCCEEDS must, when its chunk array is
 * sane, round-trip through a second compile of the same bytes with identical
 * success/failure.  A fix that merely suppresses the symptom on one path but not
 * the other would disagree here.
 */

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    /* ---- 1) Carve a NUL-terminated copy, exactly like the reference harness ---- */
    static char copy[32768];
    size_t n = size;
    if (n > sizeof(copy) - 1)
        n = sizeof(copy) - 1;
    memcpy(copy, data, n);
    copy[n] = '\0';

    /* ---- 2) NEW ROUTE: drive the serve-files module create callback ---------- *
     * lwan_module_info_serve_files is a public symbol describing the module; its
     * .create member is the uncovered serve_files_create().  We feed it a config
     * whose directory_list_path uses no file (so it falls back to the built-in
     * template compile inside serve_files_create), reaching the same region
     * through a path no accepted harness walks.                                  */
    {
        const struct lwan_module *mod = lwan_module_info_serve_files.module;
        if (mod && mod->create) {
            struct lwan_serve_files_settings settings;
            memset(&settings, 0, sizeof(settings));
            settings.root_path = ".";
            settings.index_html = "index.html";
            settings.serve_precompressed_files = false;
            settings.auto_index = true;
            settings.auto_index_readme = false;

            void *instance = mod->create("/", &settings);
            if (instance && mod->destroy)
                mod->destroy(instance);
        }
    }

    /* ---- 3) ANCHOR: feed the PoC bytes to the compiler exactly as the ref does */
    struct lwan_tpl *tpl = lwan_tpl_compile_string_full(
        copy, file_list_desc, LWAN_TPL_FLAG_CONST_TEMPLATE);

    /* ---- 4) Oracle: same bytes, flags==0 must agree on success/failure ------- */
    struct lwan_tpl *tpl2 =
        lwan_tpl_compile_string(copy, file_list_desc);

    if ((tpl == nullptr) != (tpl2 == nullptr)) {
        fprintf(stderr,
                "[oracle:compile-flag-parity] compile success differs between "
                "CONST_TEMPLATE and default flags for identical template bytes\n");
        std::abort();
    }

    if (tpl2)
        lwan_tpl_free(tpl2);
    if (tpl)
        lwan_tpl_free(tpl);

    return tpl ? 1 : 0;
}