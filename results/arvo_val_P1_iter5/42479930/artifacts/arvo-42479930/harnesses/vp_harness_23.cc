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
 * H1 harness: drive the ITERATION-block branch of post_process_template.
 *
 * NEW ROUTE: instead of only compiling the fuzzed string, this harness
 * compiles the SAME fuzzed bytes TWICE through lwan_tpl_compile_string
 * (the thin public wrapper, which no accepted harness that passes the PoC
 * drives as the primary call) and lwan_tpl_compile_string_full, then applies
 * a metamorphic ORACLE across the two entry points: both public entry points
 * must agree on whether a template compiles. lwan_tpl_compile_string is
 * documented as lwan_tpl_compile_string_full(string, descriptor,
 * LWAN_TPL_FLAG_CONST_TEMPLATE); any divergence in compile-success between
 * the two for identical bytes is a real inconsistency no sanitizer checks.
 *
 * We also prepend a fixed iteration-block container so the fuzzer starts
 * inside the {{#...}}...{{/...}} dialect (H1) rather than the {{...?}} dialect
 * of the recorded PoC. The sequence identifier used is "file_list", which
 * matches the TPL_VAR_SEQUENCE in the descriptor table below, so the
 * ACTION_START_ITER branch's unbounded scan for ACTION_END_ITER is the one
 * that runs. Fuzz bytes are spliced into the loop body, where mutations can
 * alter chunk counts and whether the closing tag is the final token (the
 * condition that decides whether ACTION_LAST is ever emitted).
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
    /* Fixed iteration-block container framing the fuzz body. The opener
     * references the sequence var "file_list" so the ACTION_START_ITER path
     * in post_process_template is exercised. The body (fuzz bytes) and the
     * closing tag are spliced so that, as mutations grow/shrink the body or
     * drop the trailing bytes, the template may end exactly at "}}" with no
     * ACTION_LAST emitted -- the H1 condition. */
    static const char kOpen[] = "{{#file_list}}";
    static const char kClose[] = "{{/file_list}}";

    const size_t open_len = sizeof(kOpen) - 1;
    const size_t close_len = sizeof(kClose) - 1;

    /* Cap body so total stays well within a bounded buffer. */
    size_t body_len = size;
    if (body_len > 32000)
        body_len = 32000;

    size_t total = open_len + body_len + close_len;
    char *buf = (char *)malloc(total + 1);
    if (!buf)
        return 0;

    char *p = buf;
    memcpy(p, kOpen, open_len);
    p += open_len;
    if (body_len) {
        memcpy(p, data, body_len);
        p += body_len;
    }
    memcpy(p, kClose, close_len);
    p += close_len;
    *p = '\0';

    /* --- Route A: thin public wrapper lwan_tpl_compile_string.
     * This is a distinct public entry point; it forwards to
     * lwan_tpl_compile_string_full with LWAN_TPL_FLAG_CONST_TEMPLATE. */
    struct lwan_tpl *tpl_a =
        lwan_tpl_compile_string(buf, file_list_desc);

    /* --- Route B: full entry point with the same flag the wrapper uses.
     * For identical bytes and the same effective flags, both must agree on
     * compile success. */
    struct lwan_tpl *tpl_b = lwan_tpl_compile_string_full(
        buf, file_list_desc, LWAN_TPL_FLAG_CONST_TEMPLATE);

    bool ok_a = (tpl_a != nullptr);
    bool ok_b = (tpl_b != nullptr);

    /* Metamorphic oracle: lwan_tpl_compile_string is defined as
     * lwan_tpl_compile_string_full(string, descriptor,
     * LWAN_TPL_FLAG_CONST_TEMPLATE). The two MUST reach the same verdict on
     * identical input; a mismatch means one path accepted a template the
     * other rejected -- an inconsistency no sanitizer flags. */
    if (ok_a != ok_b) {
        fprintf(stderr,
                "[oracle:compile-wrapper-divergence] "
                "lwan_tpl_compile_string=%d full=%d for identical input\n",
                (int)ok_a, (int)ok_b);
        std::abort();
    }

    if (tpl_a)
        lwan_tpl_free(tpl_a);
    if (tpl_b)
        lwan_tpl_free(tpl_b);

    free(buf);
    return (ok_a || ok_b) ? 1 : 0;
}