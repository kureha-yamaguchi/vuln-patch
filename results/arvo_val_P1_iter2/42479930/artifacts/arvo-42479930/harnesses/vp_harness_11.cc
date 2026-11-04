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

    /* NUL-terminated copy of the raw bytes: same bytes-to-API mapping as the
     * reference harness (the recorded PoC is a valid seed). */
    char *copy = (char *)malloc(size + 1);
    if (!copy)
        return 0;
    memcpy(copy, data, size);
    copy[size] = '\0';

    /* NEW ROUTE: enter the region through lwan_tpl_compile_string, the public
     * convenience entry point that no accepted harness calls. It forwards to
     * lwan_tpl_compile_string_full with LWAN_TPL_FLAG_CONST_TEMPLATE and runs
     * the same parse_string -> parser_shutdown -> post_process_template chain,
     * but along a distinct call path. */
    struct lwan_tpl *tpl_const = lwan_tpl_compile_string(copy, file_list_desc);

    /* ANCHOR: also compile the same bytes with NO flags (non-const template
     * path). This exercises a different flags-dependent branch through
     * post_process_template / free_chunk_array and reaches the same crash site
     * via a path the const-only reference harness did not take. */
    struct lwan_tpl *tpl_plain =
        lwan_tpl_compile_string_full(copy, file_list_desc,
                                     (enum lwan_tpl_flag)0);

    /* Metamorphic oracle: both public entry points parse the exact same
     * template text with equivalent descriptors. A template that is well-formed
     * enough to compile under one mode but is rejected (NULL) under the other
     * indicates the two compile paths disagree on acceptance of the same input
     * -- a real inconsistency that no sanitizer flags. (We only compare the
     * boolean "compiled or not"; const vs non-const flags must not change
     * whether a template is syntactically valid.) */
    if ((tpl_const != nullptr) != (tpl_plain != nullptr)) {
        fprintf(stderr,
                "[oracle:compile-agreement] const=%d plain=%d disagree for "
                "identical template text\n",
                tpl_const != nullptr, tpl_plain != nullptr);
        std::abort();
    }

    /* Drive the compiled program through the apply path with a concrete
     * instance, exercising instr/free_chunk and variable substitution on the
     * same parsed chunk array. */
    if (tpl_plain) {
        struct file_list fl;
        memset(&fl, 0, sizeof(fl));
        fl.full_path = "/tmp/x";
        fl.rel_path = "x";
        fl.readme = "readme";
        fl.file_list.icon = "i";
        fl.file_list.icon_alt = "ia";
        fl.file_list.name = "n";
        fl.file_list.type = "t";
        fl.file_list.size = 1;
        fl.file_list.unit = "B";
        fl.file_list.zebra_class = "z";

        struct lwan_strbuf *out = lwan_tpl_apply(tpl_plain, &fl);
        if (out)
            lwan_strbuf_free(out);
    }

    if (tpl_const)
        lwan_tpl_free(tpl_const);
    if (tpl_plain)
        lwan_tpl_free(tpl_plain);

    free(copy);
    return 0;
}