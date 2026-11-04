#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

extern "C" {
#include "lwan.h"
#include "lwan-template.h"
}

/*
 * H4 harness: post_process_template — quoted/plain variable chunks mixed with
 * mismatched sections.
 *
 * Root cause: post_process_template trusts the chunk array to be well formed.
 * The ACTION_VARIABLE branch blindly dereferences chunk->data as a
 * lwan_var_descriptor and classifies it by comparing descriptor->append_to_strbuf.
 * When mismatched section openers/closers leave chunks whose data pointer does
 * not correspond to its action, or an array walk steps past the allocation, the
 * READ in that branch (or in the pairing loops just above) runs off the heap
 * block.
 *
 * NEW ROUTE vs. the reference harness and already-accepted set:
 *   - we drive the SAME fuzz bytes through the public lwan_tpl_compile_string()
 *     entry point (NOT present in the accepted-call list below as an exercised
 *     route into this region; the reference harness uses
 *     lwan_tpl_compile_string_full with LWAN_TPL_FLAG_CONST_TEMPLATE only).
 *     lwan_tpl_compile_string internally calls lwan_tpl_compile_string_full
 *     WITHOUT the CONST_TEMPLATE flag, which changes text-chunk copy/free and
 *     FLAGS_NO_FREE handling around the chunk->data rewrite in
 *     post_process_template — a distinct chunk layout reaching the same branch.
 *   - we build the H4 container in-harness: we prepend a fixed scaffold of
 *     mixed variable (plain / quoted / escaped) and section tags that steer the
 *     parser into the ACTION_VARIABLE / mismatched-section branch, then splice
 *     the fuzz bytes into the identifier/body field so the fuzzer starts inside
 *     the right dialect.
 *
 * The PoC seed (bytes-to-API mapping preserved: raw NUL-terminated copy, no
 * length prefix, no re-encoding) is still a valid input here: when the fuzz
 * bytes alone already form a template, we also feed them verbatim through the
 * non-const path.
 */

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

    /* Clamp the fuzz payload to a sane size so we stay fast. */
    size_t payload_len = size;
    if (payload_len > 16384)
        payload_len = 16384;

    /*
     * Carve a one-byte selector from the first fuzz byte to choose how the
     * mixed-chunk container is assembled around the payload. We give the
     * fuzzer the whole range; every branch reaches post_process_template.
     */
    uint8_t selector = data[0];
    const uint8_t *body = data + 1;
    size_t body_len = payload_len - 1;

    /* The body is used as the identifier/text spliced into the scaffold. */
    static char scaffold[65536];

    /*
     * H4 scaffold variants: mix plain variable, quoted variable, escaped
     * variable and section openers/closers that disagree, so post_process's
     * ACTION_VARIABLE branch and pairing loops operate on a non-well-formed
     * chunk array. %.*s splices the fuzz body into the identifier position.
     */
    const char *fmt;
    switch (selector & 0x07) {
    case 0:
        /* Plain var, then if-not-empty opener closed by a plain section. */
        fmt = "{{rel_path}}{{rel_path?}}{{{rel_path}}}{{/rel_path}}%.*s";
        break;
    case 1:
        /* Nested iteration var referenced outside its sequence. */
        fmt = "{{file_list.name}}{{#file_list}}{{file_list.icon}}{{/file_list}}%.*s";
        break;
    case 2:
        /* Quoted/escaped variable mixed with a mismatched negated section. */
        fmt = "{{{rel_path}}}{{^rel_path?}}{{rel_path}}{{/rel_path}}%.*s";
        break;
    case 3:
        /* Section whose body is driven by fuzz bytes (identifier carving). */
        fmt = "{{%.*s?}}{{rel_path}}{{/rel_path}}";
        break;
    case 4:
        /* Iteration opener with fuzz-controlled name and plain var inside. */
        fmt = "{{#%.*s}}{{file_list.name}}{{/file_list}}";
        break;
    case 5:
        /* Adjacent empty sections at EOF after a variable. */
        fmt = "{{rel_path}}{{rel_path?}}{{/rel_path}}{{file_list?}}%.*s";
        break;
    case 6:
        /* Quoted variable followed by fuzz body as raw trailing text. */
        fmt = "{{{full_path}}}{{readme}}%.*s";
        break;
    default:
        /* Pure passthrough: body alone becomes the template (PoC-shaped). */
        fmt = "%.*s";
        break;
    }

    int n = snprintf(scaffold, sizeof(scaffold), fmt,
                     (int)body_len, (const char *)body);
    if (n < 0)
        return 0;
    if ((size_t)n >= sizeof(scaffold))
        scaffold[sizeof(scaffold) - 1] = '\0';

    /*
     * NEW ROUTE: non-const template compilation via the public
     * lwan_tpl_compile_string() entry point (different flag/layout path into
     * post_process_template than the reference harness's CONST_TEMPLATE call).
     */
    struct lwan_tpl *tpl =
        lwan_tpl_compile_string(scaffold, file_list_desc);
    if (tpl)
        lwan_tpl_free(tpl);

    /*
     * Also drive the raw fuzz bytes (PoC-shaped, NUL-terminated copy, no
     * re-encoding) through the same non-const path so the recorded seed stays
     * a valid input for this harness.
     */
    static char raw[16384 + 1];
    memcpy(raw, data, payload_len);
    raw[payload_len] = '\0';

    struct lwan_tpl *tpl2 =
        lwan_tpl_compile_string(raw, file_list_desc);
    if (tpl2)
        lwan_tpl_free(tpl2);

    return 0;
}