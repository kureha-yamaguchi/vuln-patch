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

/*
 * New route into the region: compile the SAME PoC bytes through the
 * auto-escape-free compilation mode (LWAN_TPL_FLAG_CONST_TEMPLATE is the
 * reference harness's mode; here we also drive a NON-const compilation path
 * so parser_init/post_process_template run with a different flag set, and we
 * add a metamorphic determinism oracle that no sanitizer performs:
 * compiling the same bytes twice must yield the same success/failure
 * verdict. A fix that makes post_process_template's behaviour depend on
 * uninitialised/overflowed chunk memory would surface here even if the
 * overflow itself were silenced.
 */
extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    char *copy = (char *)malloc(size + 1);
    if (!copy)
        return 0;
    memcpy(copy, data, size);
    copy[size] = '\0';

    /*
     * ANCHOR: feed the PoC bytes to the compiler exactly as the reference
     * harness does (NUL-terminated string, same descriptor). This reproduces
     * the parse_string -> parser_shutdown -> post_process_template path on
     * the vulnerable build.
     *
     * EXPLORE: do it under a DIFFERENT flag (non-const) first, opening the
     * compile with a distinct template_flags value through parser_init and
     * the whole parse pipeline before the anchored const-mode compile runs.
     */
    struct lwan_tpl *tpl_a = lwan_tpl_compile_string_full(
        copy, file_list_desc, (enum lwan_tpl_flag)0);

    struct lwan_tpl *tpl_b = lwan_tpl_compile_string_full(
        copy, file_list_desc, LWAN_TPL_FLAG_CONST_TEMPLATE);

    /*
     * Metamorphic / determinism oracle: for any correct implementation the
     * success verdict of compiling identical source text must be independent
     * of a second compile of the same bytes with the same flags. Run a third
     * compile matching tpl_b's flags and compare verdicts.
     */
    struct lwan_tpl *tpl_c = lwan_tpl_compile_string_full(
        copy, file_list_desc, LWAN_TPL_FLAG_CONST_TEMPLATE);

    bool ok_b = (tpl_b != nullptr);
    bool ok_c = (tpl_c != nullptr);

    if (ok_b != ok_c) {
        fprintf(stderr,
                "[oracle:compile-determinism] identical source gave "
                "different compile verdicts (%d vs %d)\n",
                (int)ok_b, (int)ok_c);
        std::abort();
    }

    if (tpl_a)
        lwan_tpl_free(tpl_a);
    if (tpl_b)
        lwan_tpl_free(tpl_b);
    if (tpl_c)
        lwan_tpl_free(tpl_c);

    free(copy);
    return 0;
}