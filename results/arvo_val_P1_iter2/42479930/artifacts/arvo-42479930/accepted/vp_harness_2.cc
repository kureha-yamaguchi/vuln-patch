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
    if (size == 0)
        return 0;

    /* NUL-terminate the fuzz payload the same way the reference harness
     * turns bytes into the API's expected C string: no re-encoding, no
     * length prefix, just a verbatim copy + terminator so the recorded
     * PoC remains a valid seed. */
    char *str = (char *)malloc(size + 1);
    if (!str)
        return 0;
    memcpy(str, data, size);
    str[size] = '\0';

    /* NEW ROUTE: lwan_tpl_compile_string() is the thinner public entry
     * point that no accepted harness exercises. It forwards into
     * lwan_tpl_compile_string_full() with flags == 0 (i.e. WITHOUT
     * LWAN_TPL_FLAG_CONST_TEMPLATE), so chunk->data / FLAGS_NO_FREE
     * bookkeeping differs from the reference harness. That walks the same
     * post_process_template()/parser_shutdown() region along a path the
     * const-template flag path does not cover. */
    struct lwan_tpl *tpl_nonconst =
        lwan_tpl_compile_string(str, file_list_desc);

    /* Also drive the same bytes through the const-template flag path, so a
     * metamorphic relation can be checked between the two compile modes.
     * Both share the exact same parser/lexer/post_process path; the ONLY
     * difference is the template flag, which must not change whether a
     * template is structurally acceptable. */
    struct lwan_tpl *tpl_const = lwan_tpl_compile_string_full(
        str, file_list_desc, LWAN_TPL_FLAG_CONST_TEMPLATE);

    /* Oracle: acceptance of a template must depend only on its syntax, not
     * on the CONST_TEMPLATE flag. A correct implementation parses the same
     * token stream in both modes; the flag only governs how chunk->data is
     * stored/freed, never whether parsing succeeds. If one mode accepts and
     * the other rejects, the two code paths have diverged in parser state
     * handling -- exactly the class of inconsistency the root-cause bug
     * lives in (mismatched chunk bookkeeping in post_process_template). */
    bool ok_nonconst = (tpl_nonconst != nullptr);
    bool ok_const = (tpl_const != nullptr);
    if (ok_nonconst != ok_const) {
        fprintf(stderr,
                "[oracle:compile-mode-divergence] const=%d nonconst=%d for "
                "same template\n",
                (int)ok_const, (int)ok_nonconst);
        std::abort();
    }

    if (tpl_nonconst)
        lwan_tpl_free(tpl_nonconst);
    if (tpl_const)
        lwan_tpl_free(tpl_const);

    free(str);
    return (ok_const || ok_nonconst) ? 1 : 0;
}