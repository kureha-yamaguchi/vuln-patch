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
    if (size < 1)
        return 0;

    /* Carve one control byte that selects how we wrap/route the payload.
     * The rest of the bytes are the raw template text (same bytes-to-API
     * mapping as the reference harness: NUL-terminated copy, no re-encoding). */
    uint8_t ctrl = data[0];
    const uint8_t *payload = data + 1;
    size_t plen = size - 1;

    static char copy[32768];
    if (plen > sizeof(copy) - 1)
        plen = sizeof(copy) - 1;
    memcpy(copy, payload, plen);
    copy[plen] = '\0';

    /* NEW ROUTE: drive the same bytes through lwan_tpl_compile_string, the
     * default-flags public wrapper (H5) — a different compile mode than the
     * reference harness's CONST_TEMPLATE path. The lexeme ownership and chunk
     * flags differ here, exercising the SAME unterminated-chunk-array
     * assumption in post_process_template through a distinct entry point.
     *
     * We deliberately NEVER call lwan_tpl_apply: the compiled program's
     * execution engine (coro / sequence rendering) is not the region under
     * test, and driving it caused harness-fault SEGVs. Compile-only keeps us
     * squarely on the post_process_template / parser_shutdown walk. */
    struct lwan_tpl *tpl_default = NULL;
    struct lwan_tpl *tpl_const = NULL;

    tpl_default = lwan_tpl_compile_string(copy, file_list_desc);

    /* ORACLE: the two public compile entry points differ only in the
     * CONST_TEMPLATE ownership flag; neither changes whether a template is
     * syntactically valid. For any correct implementation they must AGREE on
     * compile success/failure for identical source. A fix that silently
     * terminates the chunk array on one path but not the other (or that hides
     * the overflow behind one flag mode) would make these disagree. */
    tpl_const = lwan_tpl_compile_string_full(
        copy, file_list_desc, LWAN_TPL_FLAG_CONST_TEMPLATE);

    bool ok_default = (tpl_default != NULL);
    bool ok_const = (tpl_const != NULL);

    if (ok_default != ok_const) {
        fprintf(stderr,
                "[oracle:compile-mode-agree] default=%d const=%d disagree on "
                "identical template source\n",
                (int)ok_default, (int)ok_const);
        std::abort();
    }

    if (tpl_default)
        lwan_tpl_free(tpl_default);
    if (tpl_const)
        lwan_tpl_free(tpl_const);

    /* Second pass: if the control byte asks, re-wrap the payload into an
     * iteration block so mutations steer toward the ACTION_START_ITER scan
     * in post_process_template (H1 flavour), still compile-only, through the
     * default-flags wrapper. This keeps the whole harness running on the
     * FIXED build and lets the fuzzer explore the iteration-block variant. */
    if (ctrl & 0x01) {
        static char wrapped[32768];
        int n = snprintf(wrapped, sizeof(wrapped),
                         "{{#file_list}}%s{{/file_list}}", copy);
        if (n > 0 && (size_t)n < sizeof(wrapped)) {
            struct lwan_tpl *t =
                lwan_tpl_compile_string(wrapped, file_list_desc);
            if (t)
                lwan_tpl_free(t);
        }
    }

    return 0;
}