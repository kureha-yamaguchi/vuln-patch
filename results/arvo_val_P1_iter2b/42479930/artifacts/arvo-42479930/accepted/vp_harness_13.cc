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
    if (size == 0 || size > 32767)
        return 0;

    /* Carve a NUL-terminated template string from (data,size) exactly the
     * way the reference harness builds it, so the recorded PoC stays valid
     * as a seed: no re-encoding, no length prefix. */
    char *copy = static_cast<char *>(malloc(size + 1));
    if (!copy)
        return 0;
    memcpy(copy, data, size);
    copy[size] = '\0';

    /* NEW ROUTE: enter the region through lwan_tpl_compile_string, the
     * two-argument public entry point (no explicit flags) that no accepted
     * harness exercises.  This takes a DIFFERENT option path into
     * parse_string/parser_shutdown/post_process_template: the template is
     * compiled WITHOUT LWAN_TPL_FLAG_CONST_TEMPLATE, so the FLAGS_NO_FREE
     * bookkeeping that post_process_template manipulates on the chunk array
     * behaves differently than on the CONST path the known crash walked. */
    struct lwan_tpl *tpl = lwan_tpl_compile_string(copy, file_list_desc);

    if (tpl) {
        /* Drive the SAME parsed/post-processed chunk array through the
         * CONSUMER side: render it.  This walks the chunk array that
         * post_process_template rewrote (the very array whose sizing is the
         * root cause) from the execution path rather than the parse path,
         * opening a distinct route into the region's data structures. */
        struct file_list fl;
        memset(&fl, 0, sizeof(fl));
        fl.full_path = "/tmp/full";
        fl.rel_path = "rel";
        fl.readme = "readme";
        fl.file_list.generator = directory_list_generator;
        fl.file_list.icon = "icon";
        fl.file_list.icon_alt = "alt";
        fl.file_list.name = "name";
        fl.file_list.type = "type";
        fl.file_list.size = 1;
        fl.file_list.unit = "KB";
        fl.file_list.zebra_class = "zebra";

        struct lwan_strbuf *out = lwan_strbuf_new();
        if (out) {
            bool ok = lwan_tpl_apply_with_buffer(tpl, out, &fl);

            /* Metamorphic / consistency oracle: rendering the same compiled
             * template against the same data twice must yield byte-identical
             * output for any correct implementation.  A chunk array that was
             * mis-linked or mis-sized by post_process_template can make the
             * second traversal diverge even when neither pass trips ASan. */
            if (ok) {
                size_t len1 = lwan_strbuf_get_length(out);
                char *snap = static_cast<char *>(malloc(len1 + 1));
                if (snap) {
                    memcpy(snap, lwan_strbuf_get_buffer(out), len1);
                    snap[len1] = '\0';

                    lwan_strbuf_reset(out);
                    bool ok2 = lwan_tpl_apply_with_buffer(tpl, out, &fl);
                    if (ok2) {
                        size_t len2 = lwan_strbuf_get_length(out);
                        if (len2 != len1 ||
                            memcmp(snap, lwan_strbuf_get_buffer(out), len1) != 0) {
                            fprintf(stderr,
                                    "[oracle:tpl-render-nondeterministic] "
                                    "repeated apply of same template/data "
                                    "produced differing output (len %zu vs %zu)\n",
                                    len1, len2);
                            std::abort();
                        }
                    }
                    free(snap);
                }
            }

            lwan_strbuf_free(out);
        }

        lwan_tpl_free(tpl);
    }

    free(copy);
    return 0;
}