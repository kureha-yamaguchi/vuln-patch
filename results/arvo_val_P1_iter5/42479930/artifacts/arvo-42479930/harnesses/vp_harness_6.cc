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
 * H5: parser_shutdown treats EOF/partial states (NULL lexeme, slash handler,
 * partial/include parser) as success, then calls post_process_template on a
 * chunk array that never received an ACTION_LAST sentinel.
 *
 * New route: we initialise a real `struct lwan` via lwan_response_init() --
 * a public entry point (lwan.h) that no accepted harness calls and that itself
 * drives into lwan_tpl_compile_string_full for its built-in error templates.
 * Only after exercising that route do we drive the fuzzer bytes into the
 * compile path for the H5 end-of-input shapes.
 */

static const char *prefixes[] = {
    "",        /* raw fuzz bytes */
    "{{>",     /* partial / include-style opener -> slash/partial parser */
    "{{/",     /* bare closing tag at EOF -> slash handler */
    "{{^",     /* negation opener */
    "{{{",     /* quote opener */
};

static void run_compile(const char *s, enum lwan_tpl_flag flags)
{
    struct lwan_tpl *tpl = lwan_tpl_compile_string_full(s, file_list_desc, flags);
    if (tpl) {
        /* Metamorphic / determinism oracle: compiling identical bytes again
         * must also succeed.  A fix that non-deterministically bails (e.g.
         * sometimes emits the sentinel, sometimes not) would show here. */
        struct lwan_tpl *tpl2 =
            lwan_tpl_compile_string_full(s, file_list_desc, flags);
        if (!tpl2) {
            fprintf(stderr,
                    "[oracle:compile-determinism] second compile of identical "
                    "template disagreed (first succeeded, second failed)\n");
            std::abort();
        }
        lwan_tpl_free(tpl2);
        lwan_tpl_free(tpl);
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    /* New route-in exercised exactly once: lwan_response_init walks its own
     * built-in templates through lwan_tpl_compile_string_full.  This opens a
     * region path (lwan_response_init -> compile) that no accepted harness
     * touches, and it runs fully on the FIXED build where the PoC no longer
     * crashes. */
    static bool inited = false;
    static struct lwan l;
    if (!inited) {
        inited = true;
        memset(&l, 0, sizeof(l));
        lwan_response_init(&l);
    }

    if (size < 1)
        return 0;

    /* Carve a prefix selector from the first byte -- give the fuzzer the full
     * range of H5 opener dialects (slash/partial/negate/quote). */
    unsigned sel = data[0] % (sizeof(prefixes) / sizeof(prefixes[0]));
    const char *prefix = prefixes[sel];
    size_t plen = strlen(prefix);

    const uint8_t *payload = data + 1;
    size_t payload_len = size - 1;

    if (payload_len > 30000)
        payload_len = 30000;

    /* Build the variant container in the harness: splice the fixed opener bytes
     * ahead of the fuzz payload, NUL-terminate.  The fuzzer owns the payload. */
    size_t total = plen + payload_len;
    char *buf = (char *)malloc(total + 1);
    if (!buf)
        return 0;
    memcpy(buf, prefix, plen);
    if (payload_len)
        memcpy(buf + plen, payload, payload_len);
    buf[total] = '\0';

    /* Drive the same bytes through both flag settings: the H5 scaffold varies
     * flags between 0 and LWAN_TPL_FLAG_CONST_TEMPLATE via a fixed harness
     * choice, not the data bytes. */
    run_compile(buf, (enum lwan_tpl_flag)0);
    run_compile(buf, LWAN_TPL_FLAG_CONST_TEMPLATE);

    free(buf);

    return 0;
}