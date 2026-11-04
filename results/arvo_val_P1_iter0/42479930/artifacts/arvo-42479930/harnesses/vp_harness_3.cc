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
    /* Carve a NUL-terminated string identically to the reference harness's
     * bytes->API mapping, so the recorded PoC stays a valid seed. */
    if (size == 0)
        return 0;
    if (size > 32767)
        size = 32767;

    char *copy = (char *)malloc(size + 1);
    if (!copy)
        return 0;
    memcpy(copy, data, size);
    copy[size] = '\0';

    /*
     * Diverge from the reference harness: drive the SAME input through the
     * sibling public entry point lwan_tpl_compile_string() (a route-in that
     * no existing target reaches). It funnels into the exact same
     * parse_string -> parser_shutdown -> post_process_template region, but
     * with LWAN_TPL_FLAG defaults rather than CONST_TEMPLATE, so the chunk
     * flags (notably FLAGS_NO_FREE / FLAGS_CONST) differ. That changes which
     * branches post_process_template takes and therefore the stack-to-fault.
     */
    struct lwan_tpl *tpl_a = lwan_tpl_compile_string(copy, file_list_desc);

    /*
     * Metamorphic / determinism oracle: compiling the identical template
     * string a second time MUST produce the same accept/reject decision for
     * any correct implementation. The template compiler has no hidden state,
     * so success(tpl_a) must equal success(tpl_b). A fix that merely papers
     * over the overflow by, e.g., bailing out nondeterministically, or that
     * leaves post_process_template reading uninitialised/stale heap that
     * flips the result, would be caught here even if ASan stays silent.
     */
    struct lwan_tpl *tpl_b = lwan_tpl_compile_string(copy, file_list_desc);

    bool ok_a = (tpl_a != nullptr);
    bool ok_b = (tpl_b != nullptr);

    if (ok_a != ok_b) {
        fprintf(stderr,
                "[oracle:tpl-compile-determinism] identical template string "
                "yielded different compile results (%d vs %d)\n",
                (int)ok_a, (int)ok_b);
        std::abort();
    }

    if (tpl_a)
        lwan_tpl_free(tpl_a);
    if (tpl_b)
        lwan_tpl_free(tpl_b);

    /*
     * Also exercise the CONST_TEMPLATE flag path via the full entry point on
     * the same bytes, right after the non-const path, to probe re-entrant /
     * repeated use of the region with differing flags. Idempotence of the
     * accept/reject decision across the two entry points is NOT guaranteed
     * (flags legitimately change validity), so we do not assert across them;
     * we only ensure the region survives a second, differently-flagged pass.
     */
    struct lwan_tpl *tpl_c = lwan_tpl_compile_string_full(
        copy, file_list_desc, LWAN_TPL_FLAG_CONST_TEMPLATE);
    if (tpl_c)
        lwan_tpl_free(tpl_c);

    free(copy);
    return 0;
}