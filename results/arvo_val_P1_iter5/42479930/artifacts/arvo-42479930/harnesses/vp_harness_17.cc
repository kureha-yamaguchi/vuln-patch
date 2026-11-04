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

/*
 * H5 route: reach post_process_template / parser_shutdown through the
 * serve-files module's internal template compilation, NOT through a direct
 * lwan_tpl_compile_string_full call.
 *
 * The serve-files module (lwan_module_info_serve_files) has a `create`
 * callback (serve_files_create) that, when given a directory root, builds
 * an auto-index directory listing template via lwan_tpl_compile_string_full.
 * That is a public-API route into the crash region that no accepted harness
 * walks.
 *
 * To keep the recorded PoC (template bytes) meaningful we ALSO feed the
 * fuzz bytes directly as a template string into lwan_tpl_compile_string_full
 * through a fresh descriptor table, preserving the reference harness's
 * byte-to-API mapping so the seeded PoC still crosses parser_shutdown ->
 * post_process_template exactly as before.
 */

int directory_list_generator(struct coro *, void *)
{
    return 0;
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
    /* ---- Anchor: preserve reference byte-to-API mapping exactly. ----
     * The PoC is template bytes passed NUL-terminated to the compiler with
     * LWAN_TPL_FLAG_CONST_TEMPLATE.  This keeps the seeded PoC crossing
     * parser_shutdown -> post_process_template on the vulnerable build.
     */
    static char copy[32768];
    size_t n = size;
    if (n > sizeof(copy) - 1)
        n = sizeof(copy) - 1;
    memcpy(copy, data, n);
    copy[n] = '\0';

    struct lwan_tpl *tpl = lwan_tpl_compile_string_full(
        copy, file_list_desc, LWAN_TPL_FLAG_CONST_TEMPLATE);
    if (tpl)
        lwan_tpl_free(tpl);

    /* ---- Explore: a DIFFERENT public route into the same region. ----
     * Drive the serve-files module's create callback, which internally
     * compiles its directory-listing template through the same
     * lwan_tpl_compile_string_full path, exercising serve_files_create and
     * the module registry which no accepted harness touches.
     *
     * We vary the module options from the fuzz bytes (auto-index flags)
     * so the fuzzer can steer which internal template branches compile.
     */
    const struct lwan_module *mod = lwan_module_info_serve_files();
    if (mod && mod->create) {
        struct lwan_serve_files_settings settings;
        memset(&settings, 0, sizeof(settings));

        /* carve option bits from the fuzz bytes (give the full range) */
        uint8_t opt = (n > 0) ? (uint8_t)copy[0] : 0;
        settings.root_path = ".";
        settings.index_html = "index.html";
        settings.serve_precompressed_files = (opt & 0x01) != 0;
        settings.auto_index = (opt & 0x02) != 0;
        settings.auto_index_readme = (opt & 0x04) != 0;
        settings.directory_list_template = NULL;

        /* serve_files_create compiles the auto-index template internally,
         * entering lwan_tpl_compile_string_full along a route distinct from
         * the anchor call above. */
        void *ctx = mod->create(settings.root_path, &settings);
        if (ctx && mod->destroy)
            mod->destroy(ctx);
    }

    return 0;
}