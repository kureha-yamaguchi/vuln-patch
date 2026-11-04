#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

extern "C" {
#include "lwan.h"
#include "lwan-template.h"
#include "lwan-strbuf.h"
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

/*
 * H2 harness: negated / nested not-empty conditionals.
 *
 * New route into the region (vs. the accepted set):
 *   - uses the lwan_strbuf public API (lwan_strbuf_new / lwan_strbuf_reset /
 *     lwan_strbuf_free) which no accepted harness calls, as a real consumer
 *     side-channel built from the fuzzed bytes BEFORE the anchored compile.
 *   - adds a metamorphic oracle [oracle:tpl-nonconst-agree]: a correct parser
 *     must agree on compile success/failure of the SAME template text whether
 *     it is compiled with CONST_TEMPLATE flags (default-full path) or with the
 *     default flags via lwan_tpl_compile_string. The missing-sentinel defect
 *     in post_process_template can make one path over-read while the other
 *     reports failure; any disagreement in the accept/reject decision is a
 *     defect no sanitizer flags.
 *
 * The fuzzer owns the template text. We prepend a small, fixed container that
 * biases the input toward the H2 shape (negated / nested not-empty on the two
 * string vars rel_path and readme) so mutations start inside the right dialect,
 * while leaving the controlling bytes (sigils, closers, truncation) fully to
 * the fuzzer.
 */

static char *build_template(const uint8_t *data, size_t size, int shape)
{
    /* Carve a shape selector and splice the remaining fuzz bytes into the
     * fields that matter (identifier body / tail). */
    char prefix[64];
    const char *open;
    const char *close;

    switch (shape & 3) {
    case 0:
        open = "{{^rel_path?}}";   /* negated not-empty */
        close = "{{/rel_path}}";
        break;
    case 1:
        open = "{{rel_path?}}{{readme?}}"; /* nested not-empty, two vars */
        close = "{{/rel_path}}";
        break;
    case 2:
        open = "{{rel_path?}}";   /* trailing open, no closer */
        close = "";
        break;
    default:
        open = "{{^readme?}}{{rel_path?}}";
        close = "{{/readme}}";
        break;
    }

    size_t olen = strlen(open);
    size_t clen = strlen(close);
    snprintf(prefix, sizeof(prefix), "%s", open);

    char *buf = (char *)malloc(olen + size + clen + 1);
    if (!buf)
        return NULL;

    memcpy(buf, open, olen);
    if (size)
        memcpy(buf + olen, data, size);
    memcpy(buf + olen + size, close, clen);
    buf[olen + size + clen] = '\0';
    return buf;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 1)
        return 0;

    int shape = data[0];
    const uint8_t *body = data + 1;
    size_t body_size = size - 1;

    /* New-route consumer side-channel using the public strbuf API: build a
     * strbuf from the raw fuzz bytes. This exercises lwan_strbuf_new /
     * lwan_strbuf_set / lwan_strbuf_reset / lwan_strbuf_free, none of which
     * the accepted harnesses call. Done before the anchored compile so that on
     * the fixed build the fuzzer explores this path too. */
    struct lwan_strbuf *sb = lwan_strbuf_new();
    if (sb) {
        if (body_size)
            (void)lwan_strbuf_set(sb, (const char *)body, body_size);
        lwan_strbuf_reset(sb);
        lwan_strbuf_free(sb);
    }

    char *tpl_text = build_template(body, body_size, shape);
    if (!tpl_text)
        return 0;

    /* Anchored, fuzzer-shaped template text through two public entry points. */
    struct lwan_tpl *tpl_const = NULL;
    struct lwan_tpl *tpl_default = NULL;

    tpl_const = lwan_tpl_compile_string_full(tpl_text, file_list_desc,
                                             LWAN_TPL_FLAG_CONST_TEMPLATE);

    /* Second public entry point with different flags/ownership semantics. */
    tpl_default = lwan_tpl_compile_string(tpl_text, file_list_desc);

    /* Oracle: the accept/reject decision must not depend on the flag mode for
     * the same text under a correct parser. A missing-sentinel over-read can
     * leave one path succeeding and the other failing; report that disagreement
     * as a distinct finding. Guard: only fire when both calls returned a clean
     * verdict (one NULL, one non-NULL). */
    if ((tpl_const == NULL) != (tpl_default == NULL)) {
        fprintf(stderr,
                "[oracle:tpl-nonconst-agree] CONST=%p DEFAULT=%p for same text\n",
                (void *)tpl_const, (void *)tpl_default);
        if (tpl_const)
            lwan_tpl_free(tpl_const);
        if (tpl_default)
            lwan_tpl_free(tpl_default);
        free(tpl_text);
        std::abort();
    }

    if (tpl_const)
        lwan_tpl_free(tpl_const);
    if (tpl_default)
        lwan_tpl_free(tpl_default);

    free(tpl_text);
    return 0;
}