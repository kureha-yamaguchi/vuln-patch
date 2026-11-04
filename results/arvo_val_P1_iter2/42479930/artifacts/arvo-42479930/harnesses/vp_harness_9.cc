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

    /* Carve a NUL-terminated template string from the raw bytes, keeping the
     * exact bytes-to-API mapping the reference harness uses so the recorded
     * PoC remains a valid seed. */
    char *copy = static_cast<char *>(malloc(size + 1));
    if (!copy)
        return 0;
    memcpy(copy, data, size);
    copy[size] = '\0';

    /* ROUTE: primary entry via lwan_tpl_compile_string (the sibling public
     * wrapper that no accepted harness calls). This reaches parse_string ->
     * parser_shutdown -> post_process_template through the default-flags path
     * (no LWAN_TPL_FLAG_CONST_TEMPLATE), a distinct call site into the region. */
    struct lwan_tpl *tpl_a =
        lwan_tpl_compile_string(copy, file_list_desc);

    /* Metamorphic / cross-entry-point oracle:
     * The two public compile entry points differ only in that
     * lwan_tpl_compile_string calls lwan_tpl_compile_string_full with
     * LWAN_TPL_FLAG_CONST_TEMPLATE. The CONST flag governs chunk ownership /
     * FLAGS_NO_FREE handling, not whether a template is syntactically valid.
     * For any correct implementation, a template string that parses
     * successfully under one flag set must parse successfully under the other,
     * because post_process_template's structural validation
     * (matching if/iter/end chunks) is flag-independent. A divergence here
     * means a fix changed structural acceptance based on the ownership flag,
     * which would be a behavioural regression no sanitizer catches. */
    struct lwan_tpl *tpl_b =
        lwan_tpl_compile_string_full(copy, file_list_desc,
                                     LWAN_TPL_FLAG_CONST_TEMPLATE);

    bool ok_a = (tpl_a != nullptr);
    bool ok_b = (tpl_b != nullptr);

    if (ok_a != ok_b) {
        fprintf(stderr,
                "[oracle:compile-entrypoint-divergence] "
                "lwan_tpl_compile_string=%d lwan_tpl_compile_string_full(CONST)=%d "
                "for identical template bytes\n",
                (int)ok_a, (int)ok_b);
        std::abort();
    }

    /* Idempotence of success: recompiling the same string with the same flags
     * must yield the same success/failure verdict. A stateful corruption in
     * the shared descriptor / symtab handling would show up as a flip. */
    if (ok_a) {
        struct lwan_tpl *tpl_c =
            lwan_tpl_compile_string(copy, file_list_desc);
        bool ok_c = (tpl_c != nullptr);
        if (ok_c != ok_a) {
            fprintf(stderr,
                    "[oracle:compile-nondeterminism] "
                    "first=%d second=%d for identical template bytes\n",
                    (int)ok_a, (int)ok_c);
            std::abort();
        }
        if (tpl_c)
            lwan_tpl_free(tpl_c);
    }

    if (tpl_a)
        lwan_tpl_free(tpl_a);
    if (tpl_b)
        lwan_tpl_free(tpl_b);

    free(copy);
    return 0;
}