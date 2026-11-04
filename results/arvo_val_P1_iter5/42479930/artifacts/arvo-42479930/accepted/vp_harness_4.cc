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
     * H4 route: drive post_process_template's ACTION_VARIABLE /
     * FLAGS_QUOTE branch via a quoted variable ({{{...}}}) that ends the
     * template with no trailing text, so no ACTION_LAST sentinel is emitted.
     *
     * NEW ROUTE: we enter the region through lwan_tpl_compile_string, the
     * two-argument public entry point that no accepted harness calls, rather
     * than lwan_tpl_compile_string_full which the whole current set uses.
     */

    if (size == 0)
        return 0;

    /*
     * Container for the quoted-variable dialect. One byte of the fuzz input
     * selects whether we prepend a quoted-variable header so the fuzzer
     * starts inside the {{{...}}} branch instead of having to discover it.
     * The remaining bytes become the template payload with the PoC-faithful
     * mapping (raw bytes, NUL-terminated, no re-encoding).
     */
    uint8_t mode = data[0];
    const uint8_t *payload = data + 1;
    size_t payload_len = size - 1;

    /* Fixed header fragments that steer into the escaped/quoted branches. */
    static const char *const headers[] = {
        "",                                    /* 0: raw payload, keep PoC seed valid */
        "{{{rel_path}}}",                      /* 1: quoted var, no trailing -> no sentinel */
        "{{rel_path?}}{{{full_path}}}",        /* 2: ? block then quoted var */
        "{{#file_list}}{{{readme}}}",          /* 3: iter opener then quoted var, unterminated */
        "{{{full_path}}}{{{rel_path}}}",       /* 4: two consecutive quoted vars */
    };
    const char *hdr = headers[mode % (sizeof(headers) / sizeof(headers[0]))];
    size_t hdr_len = strlen(hdr);

    size_t total = hdr_len + payload_len;
    /* keep per-input work bounded */
    if (total > 65536)
        return 0;

    char *tpl_str = (char *)malloc(total + 1);
    if (!tpl_str)
        return 0;

    memcpy(tpl_str, hdr, hdr_len);
    if (payload_len)
        memcpy(tpl_str + hdr_len, payload, payload_len);
    tpl_str[total] = '\0';

    /* Primary anchored call through the NEW public entry point. */
    struct lwan_tpl *tpl = lwan_tpl_compile_string(tpl_str, file_list_desc);

    /*
     * Metamorphic oracle: compilation of an identical string must be
     * deterministic in its success/failure outcome. A correct
     * implementation that either accepts or rejects a template must do so
     * consistently; divergence means parser state leaked across runs or a
     * fix left a half-constructed chunk array that is sometimes salvaged.
     */
    struct lwan_tpl *tpl2 = lwan_tpl_compile_string(tpl_str, file_list_desc);
    bool ok1 = (tpl != nullptr);
    bool ok2 = (tpl2 != nullptr);
    if (ok1 != ok2) {
        fprintf(stderr,
                "[oracle:tpl-determinism] same template compiled with "
                "divergent success: %d vs %d\n",
                (int)ok1, (int)ok2);
        std::abort();
    }

    if (tpl2)
        lwan_tpl_free(tpl2);
    if (tpl)
        lwan_tpl_free(tpl);

    free(tpl_str);

    return 0;
}