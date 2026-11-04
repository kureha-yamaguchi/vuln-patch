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
    /*
     * NEW ROUTE:
     *   This harness drives the SAME fuzz bytes through the default-flag
     *   public wrapper lwan_tpl_compile_string() FIRST (H5: non-const
     *   template flag mode), then compares its accept/reject verdict against
     *   the const-template path.
     *
     *   lwan_tpl_compile_string() internally calls:
     *       lwan_tpl_compile_string_full(string, descriptor, 0)
     *   i.e. flags == 0, NOT LWAN_TPL_FLAG_CONST_TEMPLATE. That changes
     *   lexeme ownership and chunk FLAGS_NO_FREE behaviour around the very
     *   same unterminated chunk array named in the root cause, exercising a
     *   free path the const-template reference harness never reaches.
     *
     *   The anchor (PoC seed) still reaches parse_string/parser_shutdown/
     *   post_process_template through this wrapper, so the recorded input is
     *   a valid seed. On a FIXED build, where the overflow is gone, we then
     *   run an ORACLE: the GRAMMATICAL validity of a template cannot depend
     *   on the ownership-only flag. If one flag mode compiles and the other
     *   rejects for the SAME bytes, the two paths disagree about array
     *   well-formedness — exactly the sentinel/ownership asymmetry the root
     *   cause describes.
     */

    /* Copy the fuzz bytes into a NUL-terminated buffer, same mapping as the
     * reference harness (no length prefix, no re-encoding). */
    static char copy[32768];
    size_t n = size;
    if (n > sizeof(copy) - 1)
        n = sizeof(copy) - 1;
    memcpy(copy, data, n);
    copy[n] = '\0';

    /* Route 1 (NEW): default-flag public wrapper (non-const mode, flags==0). */
    struct lwan_tpl *tpl_default = lwan_tpl_compile_string(copy, file_list_desc);
    bool default_ok = (tpl_default != nullptr);

    /* Route 2: const-template mode on identical bytes. Use a fresh copy so the
     * two compilations never share any buffer the library might own. */
    static char copy2[32768];
    memcpy(copy2, copy, n);
    copy2[n] = '\0';

    struct lwan_tpl *tpl_const =
        lwan_tpl_compile_string_full(copy2, file_list_desc,
                                     LWAN_TPL_FLAG_CONST_TEMPLATE);
    bool const_ok = (tpl_const != nullptr);

    /*
     * ORACLE: the only difference between these two calls is the ownership
     * flag. Template grammar/validity is flag-independent, so a well-formed
     * template must compile (or fail) the same way in both modes. A
     * divergence on a FIXED build signals that one path's sentinel/ownership
     * handling of the chunk array differs from the other's — a sibling of the
     * reported out-of-bounds walk.
     */
    if (default_ok != const_ok) {
        fprintf(stderr,
                "[oracle:flag-mode-disagree] lwan_tpl_compile_string "
                "(default flags) %s but CONST_TEMPLATE %s for identical "
                "template bytes\n",
                default_ok ? "accepted" : "rejected",
                const_ok ? "accepted" : "rejected");
        if (tpl_default)
            lwan_tpl_free(tpl_default);
        if (tpl_const)
            lwan_tpl_free(tpl_const);
        std::abort();
    }

    if (tpl_default)
        lwan_tpl_free(tpl_default);
    if (tpl_const)
        lwan_tpl_free(tpl_const);

    return 0;
}