#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

extern "C" {
#include "lwan.h"
#include "lwan-template.h"
}

/* A sequence generator for the sequence descriptor below. */
extern "C" int directory_list_generator(struct coro *, void *)
{
    return 0;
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

/* A DIFFERENT descriptor whose identifier names do NOT match the PoC's
 * `rel_path`.  This forces parser_shutdown / post_process_template into the
 * H2/H5 sibling states: a closing tag that names an identifier unknown to
 * this descriptor, or a `?`/iteration opener whose matching close names a
 * different variable, so the ACTION_* scan relies entirely on the (possibly
 * missing) ACTION_LAST sentinel. */
struct alt_ctx {
    const char *name;
    const char *value;
    struct {
        coro_function_t generator;
        const char *item;
    } items;
};

#undef TPL_STRUCT
#define TPL_STRUCT struct alt_ctx
static const struct lwan_var_descriptor alt_desc[] = {
    TPL_VAR_STR(name),
    TPL_VAR_STR(value),
    TPL_VAR_SEQUENCE(items,
                     directory_list_generator,
                     ((const struct lwan_var_descriptor[]){
                         TPL_VAR_STR(items.item),
                         TPL_VAR_SENTINEL,
                     })),
    TPL_VAR_SENTINEL,
};

/* An EMPTY descriptor table (sentinel only): every identifier the template
 * mentions is unknown, maximising the chance of an opener whose close never
 * matches, i.e. the H2/H5 missing-sentinel scan. */
#undef TPL_STRUCT
#define TPL_STRUCT struct alt_ctx
static const struct lwan_var_descriptor empty_desc[] = {
    TPL_VAR_SENTINEL,
};

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    /* --- ANCHOR: feed the PoC bytes to the API EXACTLY as the reference
     * harness does, so the recorded PoC still reproduces whatever it hits.
     * Same buffer construction (copy + NUL-terminate), same flags, same
     * descriptor. --- */
    static char copy[32768];
    size_t n = size;
    if (n > sizeof(copy) - 1)
        n = sizeof(copy) - 1;
    memcpy(copy, data, n);
    copy[n] = '\0';

    /* --- NEW ROUTE 1: lwan_tpl_compile_string (the two-argument public
     * entry point that no accepted harness calls).  It routes into
     * lwan_tpl_compile_string_full -> parse_string -> parser_shutdown ->
     * post_process_template with flags==0 (NOT CONST_TEMPLATE), a distinct
     * option path the reference set never drives. --- */
    struct lwan_tpl *t0 = lwan_tpl_compile_string(copy, file_list_desc);

    /* --- NEW ROUTE 2: same bytes, but compiled against the EMPTY descriptor.
     * Here the template's identifiers (e.g. `rel_path`) are all unknown, so an
     * ACTION_IF_VARIABLE_NOT_EMPTY opener's matching close can never satisfy
     * the data-equality test and the scan depends only on ACTION_LAST — the
     * H5/H2 sibling state. --- */
    struct lwan_tpl *t1 =
        lwan_tpl_compile_string_full(copy, empty_desc,
                                     (enum lwan_tpl_flag)0);

    /* --- NEW ROUTE 3: same bytes against the alt descriptor whose variables
     * are `name`/`value`/`items` (none matching the PoC). --- */
    struct lwan_tpl *t2 =
        lwan_tpl_compile_string_full(copy, alt_desc,
                                     (enum lwan_tpl_flag)0);

    /* --- EXPLORE: carve a one-byte selector from the fuzz input to wrap the
     * remaining payload in a different block kind, steering the parser into
     * the partial/negation/quote end-of-input states (H5) that terminate a
     * template right at a closing `}}` with no trailing text.  The fuzzer owns
     * the body bytes; only the wrapper shape is fixed. --- */
    if (size >= 1) {
        unsigned sel = data[0] & 0x7u;
        const char *body = copy; /* reuse PoC-derived text as the inner body */

        char wrapped[32768 + 64];
        int w = 0;
        switch (sel) {
        case 0:
            /* partial/include that ends exactly at `}}` */
            w = snprintf(wrapped, sizeof(wrapped), "{{>%s}}", body);
            break;
        case 1:
            /* bare closing tag at EOF */
            w = snprintf(wrapped, sizeof(wrapped), "{{/%s}}", body);
            break;
        case 2:
            /* negated var-not-empty ending right at the close */
            w = snprintf(wrapped, sizeof(wrapped), "{{^%s?}}{{/%s}}", body, body);
            break;
        case 3:
            /* iteration block closed by a DIFFERENT name, ending at `}}` */
            w = snprintf(wrapped, sizeof(wrapped), "{{#%s}}{{/other}}", body);
            break;
        case 4:
            /* quoted/escaped variable with no trailing text */
            w = snprintf(wrapped, sizeof(wrapped), "{{{%s}}}", body);
            break;
        case 5:
            /* var-not-empty opener with mismatched close at EOF */
            w = snprintf(wrapped, sizeof(wrapped), "{{%s?}}{{/mismatch}}", body);
            break;
        case 6:
            /* unmatched opener: no close at all, template ends mid-block */
            w = snprintf(wrapped, sizeof(wrapped), "{{#%s}}", body);
            break;
        default:
            /* bare variable ending right at `}}` */
            w = snprintf(wrapped, sizeof(wrapped), "{{%s}}", body);
            break;
        }
        (void)w;

        struct lwan_tpl *t3 =
            lwan_tpl_compile_string_full(wrapped, alt_desc,
                                         (enum lwan_tpl_flag)0);
        struct lwan_tpl *t4 =
            lwan_tpl_compile_string_full(wrapped, empty_desc,
                                         LWAN_TPL_FLAG_CONST_TEMPLATE);

        /* ORACLE: compiling the SAME source text with two descriptors that
         * both lack the referenced identifiers must agree on whether the
         * template is well-formed.  The parse structure (sentinel balancing)
         * is a property of the text, not of which unknown variables exist.
         * If one accepts and the other rejects for text whose only variables
         * are unknown to both, the compiler's acceptance decision disagrees
         * with itself — a correctness bug around the same end-of-input /
         * sentinel handling the root cause lives in. */
        if ((t3 != nullptr) != (t4 != nullptr)) {
            fprintf(stderr,
                    "[oracle:compile-agreement] same source, two all-unknown "
                    "descriptors disagreed on acceptance (alt=%p const=%p)\n",
                    (void *)t3, (void *)t4);
            std::abort();
        }

        if (t3)
            lwan_tpl_free(t3);
        if (t4)
            lwan_tpl_free(t4);
    }

    if (t0)
        lwan_tpl_free(t0);
    if (t1)
        lwan_tpl_free(t1);
    if (t2)
        lwan_tpl_free(t2);

    return 0;
}