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
 * H5 route: parser_shutdown is the only gate before post_process_template.
 * It does not verify that the last emitted chunk is ACTION_LAST or that
 * opener/closer kinds agree; it only checks the stack, symtab, negate and
 * quote flags.  We steer the fuzzer toward inputs that end *inside* a tag or
 * just after a stray closer -- `{{rel_path?}}{{/rel_path}}{{`, `{{/rel_path}}`,
 * `{{rel_path?}}}}` -- by splicing a known, library-recognised identifier into
 * a header built here, so the parser starts inside the right dialect.
 *
 * Distinct route vs. the reference harness:
 *   - we drive the SAME bytes first through the public 2-arg wrapper
 *     lwan_tpl_compile_string() (an entry point no accepted harness calls),
 *   - then through lwan_tpl_compile_string_full() in NON-const mode (a
 *     different template-flag path that changes chunk layout / FLAGS_NO_FREE
 *     handling around post_process_template),
 *   - and, on any template that survives compilation, we render it with
 *     lwan_tpl_apply() so the interpreter walks the same chunk pairing at
 *     render time (H7 territory).
 *
 * Metamorphic oracle: compilation success/failure must be independent of
 * which public compile wrapper is used for the identical source text.  Any
 * disagreement means the two front-ends built structurally different chunk
 * arrays from the same bytes -- exactly the "opener/closer agree" assumption
 * this region relies on.
 */

static char *make_source(const uint8_t *data, size_t size)
{
    /*
     * Header carves a "tag mode" selector from the first byte and prefixes a
     * known identifier fragment so the fuzzer begins inside a tag dialect the
     * descriptor table recognises, instead of discovering it from scratch.
     * The remainder of the fuzz bytes is spliced in verbatim (no re-encoding,
     * so the recorded PoC remains a valid seed once it reaches the raw tail).
     */
    static const char *openers[4] = {
        "{{rel_path?}}",   /* if-not-empty */
        "{{/rel_path}}",   /* stray closer */
        "{{rel_path?}}",   /* paired then truncated via tail */
        "",                /* pure passthrough of fuzz bytes (PoC-compatible) */
    };

    unsigned sel = size ? (data[0] & 3u) : 3u;
    const uint8_t *payload = data;
    size_t payload_len = size;

    /* For selectors that prepend a header, consume the selector byte. */
    if (size && sel != 3u) {
        payload = data + 1;
        payload_len = size - 1;
    }

    const char *prefix = openers[sel];
    size_t prefix_len = strlen(prefix);

    char *buf = (char *)malloc(prefix_len + payload_len + 1);
    if (!buf)
        return nullptr;

    memcpy(buf, prefix, prefix_len);
    if (payload_len)
        memcpy(buf + prefix_len, payload, payload_len);
    buf[prefix_len + payload_len] = '\0';
    return buf;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size > 32768)
        size = 32768;

    char *src = make_source(data, size);
    if (!src)
        return 0;

    /* Route A: public 2-arg wrapper (uncovered entry point). */
    struct lwan_tpl *tpl_a =
        lwan_tpl_compile_string(src, file_list_desc);

    /* Route B: full entry point in NON-const mode -- different chunk layout
     * and FLAGS_NO_FREE handling around the same post_process_template. */
    struct lwan_tpl *tpl_b =
        lwan_tpl_compile_string_full(src, file_list_desc,
                                     (enum lwan_tpl_flag)0);

    /* Metamorphic oracle: identical source must compile-or-reject consistently
     * across the two front-ends.  A divergence exposes a structural mismatch
     * in the chunk array the pairing walk trusts. */
    bool ok_a = (tpl_a != nullptr);
    bool ok_b = (tpl_b != nullptr);
    if (ok_a != ok_b) {
        fprintf(stderr,
                "[oracle:compile-wrapper-divergence] "
                "lwan_tpl_compile_string=%d full(nonconst)=%d\n",
                (int)ok_a, (int)ok_b);
        std::abort();
    }

    /* Render path (H7): drive the surviving template through the interpreter
     * so it walks the same pairing assumption at apply time. */
    if (tpl_a) {
        struct file_list fl;
        memset(&fl, 0, sizeof(fl));
        fl.full_path = "/";
        fl.rel_path = "";          /* empty -> if-not-empty takes the empty branch */
        fl.readme = "readme";
        fl.file_list.generator = directory_list_generator;

        struct lwan_strbuf *out = lwan_tpl_apply(tpl_a, &fl);
        if (out)
            lwan_strbuf_free(out);
    }

    if (tpl_a)
        lwan_tpl_free(tpl_a);
    if (tpl_b)
        lwan_tpl_free(tpl_b);

    free(src);
    return 0;
}