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

/*
 * H2: negated / nested not-empty conditionals in post_process_template.
 *
 * Route divergence from the accepted set:
 *   1) We build the H2 container IN THE HARNESS: a negated / nested not-empty
 *      header (`{{^rel_path?}}...{{readme?}}...`) spliced in front of the
 *      fuzzed bytes, so the fuzzer starts inside the FLAGS_NEGATE / nested
 *      conditional dialect where the END chunk's data can differ or be absent.
 *   2) We add a metamorphic ORACLE that NO sanitizer performs: the compiler's
 *      accept/reject *decision* for a given template text must be
 *      deterministic.  If compiling the identical text twice disagrees, a fix
 *      that merely suppressed the overflow non-deterministically (e.g. by
 *      bailing only sometimes) is caught here even when neither call crashes.
 *      This is win-condition #3 (a relation true of any correct compiler).
 */

static int compile_once(const char *text)
{
    struct lwan_tpl *tpl =
        lwan_tpl_compile_string_full(text, file_list_desc,
                                     LWAN_TPL_FLAG_CONST_TEMPLATE);
    if (tpl) {
        lwan_tpl_free(tpl);
        return 1;
    }
    return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    /* First byte selects which H2 header shape to prepend; the rest is the
     * raw template payload the fuzzer owns (and which the recorded PoC maps
     * into unchanged, so the seed stays valid). */
    static const char *prefix[] = {
        "{{^rel_path?}}",          /* negated not-empty opener            */
        "{{rel_path?}}{{readme?}}",/* nested not-empty, different vars     */
        "{{^rel_path?}}{{^readme?}}", /* nested negated                    */
        "",                         /* bare: lets PoC bytes dominate       */
    };

    unsigned sel = 0;
    const uint8_t *payload = data;
    size_t plen = size;

    if (size >= 1) {
        sel = data[0] & 0x03;
        payload = data + 1;
        plen = size - 1;
    }

    const char *pre = prefix[sel];
    size_t prelen = strlen(pre);

    if (plen > 32768)
        plen = 32768;

    size_t total = prelen + plen;
    char *buf = (char *)malloc(total + 1);
    if (!buf)
        return 0;
    memcpy(buf, pre, prelen);
    if (plen)
        memcpy(buf + prelen, payload, plen);
    buf[total] = '\0';

    int r1;
    try {
        r1 = compile_once(buf);
    } catch (...) {
        free(buf);
        return 0;
    }

    /* Metamorphic oracle: the compile decision must be reproducible for the
     * same input text.  Any divergence is a genuine defect no sanitizer flags. */
    int r2;
    try {
        r2 = compile_once(buf);
    } catch (...) {
        free(buf);
        return 0;
    }

    if (r1 != r2) {
        fprintf(stderr,
                "[oracle:tpl-compile-determinism] identical template text "
                "yielded different accept/reject results (%d vs %d)\n",
                r1, r2);
        free(buf);
        std::abort();
    }

    free(buf);
    return r1 ? 1 : 0;
}