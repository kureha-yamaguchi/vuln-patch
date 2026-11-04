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
    if (size == 0 || size > 65536)
        return 0;

    /* Same bytes-to-API mapping as the reference harness: NUL-terminated
     * copy of the raw payload, no length prefix, no re-encoding. */
    char *copy = static_cast<char *>(malloc(size + 1));
    if (!copy)
        return 0;
    memcpy(copy, data, size);
    copy[size] = '\0';

    /* NEW ROUTE: drive the identical input through lwan_tpl_compile_string,
     * the public entry point that compiles WITHOUT
     * LWAN_TPL_FLAG_CONST_TEMPLATE. This exercises post_process_template /
     * free_chunk_array along the non-const chunk-ownership path (the
     * FLAGS_NO_FREE handling differs from the const-template path that the
     * existing harnesses walk), reaching the same region through a call that
     * no accepted harness makes. We run this FIRST so that on a fixed build
     * the whole harness proceeds and the fuzzer explores from here. */
    struct lwan_tpl *tpl_nonconst =
        lwan_tpl_compile_string(copy, file_list_desc);
    bool ok_nonconst = (tpl_nonconst != NULL);

    /* Metamorphic oracle: compilation success is a pure function of the
     * (identical) template string and descriptor. Compiling the same bytes
     * again via the const-template path must agree on whether parsing
     * succeeded. Any correct implementation keeps this invariant regardless
     * of the CONST flag, which only affects chunk ownership, not whether the
     * template is structurally valid. A disagreement means one path accepted
     * a template the other rejected, i.e. a parser-state inconsistency in the
     * region under analysis. */
    struct lwan_tpl *tpl_const = lwan_tpl_compile_string_full(
        copy, file_list_desc, LWAN_TPL_FLAG_CONST_TEMPLATE);
    bool ok_const = (tpl_const != NULL);

    if (ok_nonconst != ok_const) {
        fprintf(stderr,
                "[oracle:compile-agree] const-flag changed parse outcome "
                "(nonconst=%d const=%d)\n",
                (int)ok_nonconst, (int)ok_const);
        std::abort();
    }

    if (tpl_const)
        lwan_tpl_free(tpl_const);
    if (tpl_nonconst)
        lwan_tpl_free(tpl_nonconst);

    free(copy);

    return (ok_nonconst || ok_const) ? 1 : 0;
}