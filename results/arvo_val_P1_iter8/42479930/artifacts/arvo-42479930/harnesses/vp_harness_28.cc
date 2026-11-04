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
 * H2: negated / nested not-empty conditionals.
 *
 * The root cause is that post_process_template walks forward with an
 * unbounded chunk++ relying on an ACTION_LAST sentinel and a matching END
 * chunk whose ->data equals the opener's ->data. A negated opener
 * ({{^rel_path?}}) or nested not-empty conditionals on different variables
 * (rel_path/readme) can leave the END chunk's data mismatched or the
 * sentinel missing, so the scan runs off the heap array.
 *
 * Route divergence from the accepted set:
 *   - we still anchor on lwan_tpl_compile_string_full with the PoC's exact
 *     bytes-to-API mapping (NUL-terminated copy of the fuzz bytes), so the
 *     recorded PoC remains a valid seed and reaches post_process_template;
 *   - BUT before/around that we also build a nested/negated container from
 *     the fuzz bytes to steer toward H2, and crucially we drive any
 *     successfully-compiled template through lwan_tpl_apply() -- the
 *     template EXECUTION consumer that walks the compiled chunk program to
 *     ACTION_LAST following cd->chunk pointers set by post_process_template.
 *     No accepted harness calls lwan_tpl_apply, so this opens a new route
 *     (the H6 consumer side) through the same malformed-array root cause.
 */

static struct lwan_tpl *try_compile(const char *s, enum lwan_tpl_flag flags)
{
    struct lwan_tpl *tpl = NULL;
    try {
        tpl = lwan_tpl_compile_string_full(s, file_list_desc, flags);
    } catch (...) {
        return NULL;
    }
    return tpl;
}

static void run_apply(struct lwan_tpl *tpl)
{
    if (!tpl)
        return;

    struct file_list fl;
    memset(&fl, 0, sizeof(fl));
    fl.full_path = "/tmp/full";
    fl.rel_path = "rel";
    fl.readme = "readme contents";
    fl.file_list.generator = directory_list_generator;
    fl.file_list.icon = "icon";
    fl.file_list.icon_alt = "alt";
    fl.file_list.name = "name";
    fl.file_list.type = "type";
    fl.file_list.size = 1;
    fl.file_list.unit = "KB";
    fl.file_list.zebra_class = "even";

    struct lwan_strbuf *buf = NULL;
    try {
        /* lwan_tpl_apply walks the compiled chunk program following the
         * cd->chunk pointers written by post_process_template, to ACTION_LAST.
         * This is the consumer that trusts the array shape. */
        buf = lwan_tpl_apply(tpl, &fl);
    } catch (...) {
        buf = NULL;
    }

    if (buf) {
        try {
            lwan_strbuf_free(buf);
        } catch (...) {
        }
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size == 0)
        return 0;

    /* Anchor copy: exact PoC bytes-to-API mapping (NUL-terminated copy). */
    static char copy[32768];
    size_t n = size;
    if (n > sizeof(copy) - 1)
        n = sizeof(copy) - 1;
    memcpy(copy, data, n);
    copy[n] = '\0';

    /*
     * First, run the anchored route the PoC was shaped for, AND exercise the
     * new consumer route (apply) on whatever compiles.  On the fixed build,
     * where the compile no longer overflows, this reaches lwan_tpl_apply and
     * lets the fuzzer explore execution of these conditional/iteration
     * programs.
     */
    struct lwan_tpl *tpl_const = try_compile(copy, LWAN_TPL_FLAG_CONST_TEMPLATE);
    run_apply(tpl_const);

    /*
     * H2 steering container: splice the fuzz bytes (as an identifier body)
     * into a negated / nested not-empty conditional skeleton so the fuzzer
     * starts inside the branch that post_process_template mis-walks. We carve
     * one control byte to pick the sigil and the nesting shape, and feed the
     * rest as the raw inner text (which the fuzzer owns and may mutate into
     * matching/mismatching closers).
     */
    unsigned char ctl = data[0];
    const char *inner = copy; /* reuse NUL-terminated fuzz text as body */

    char skel[33000];
    int w = 0;

    switch (ctl & 0x7) {
    case 0:
        /* negated not-empty opener, then raw body (may or may not close) */
        w = snprintf(skel, sizeof(skel), "{{^rel_path?}}%s", inner);
        break;
    case 1:
        /* nested not-empty on different vars, body inside */
        w = snprintf(skel, sizeof(skel),
                     "{{rel_path?}}{{readme?}}%s{{/readme}}{{/rel_path}}",
                     inner);
        break;
    case 2:
        /* mismatched nesting: inner closer for outer var */
        w = snprintf(skel, sizeof(skel),
                     "{{rel_path?}}{{readme?}}%s{{/rel_path}}", inner);
        break;
    case 3:
        /* trailing open not-empty with no closer at all */
        w = snprintf(skel, sizeof(skel), "{{rel_path?}}%s", inner);
        break;
    case 4:
        /* negated nested, same var */
        w = snprintf(skel, sizeof(skel),
                     "{{^rel_path?}}{{rel_path?}}%s{{/rel_path}}", inner);
        break;
    case 5:
        /* iteration wrapping a not-empty (H1 x H2 cross) */
        w = snprintf(skel, sizeof(skel),
                     "{{#file_list}}{{rel_path?}}%s{{/file_list}}", inner);
        break;
    case 6:
        /* not-empty wrapping iteration, no end iter */
        w = snprintf(skel, sizeof(skel),
                     "{{rel_path?}}{{#file_list}}%s{{/rel_path}}", inner);
        break;
    default:
        /* body then negated closer only */
        w = snprintf(skel, sizeof(skel), "%s{{^readme?}}", inner);
        break;
    }

    if (w < 0)
        return tpl_const ? 1 : 0;
    if ((size_t)w >= sizeof(skel))
        skel[sizeof(skel) - 1] = '\0';

    struct lwan_tpl *tpl_h2 =
        try_compile(skel, LWAN_TPL_FLAG_CONST_TEMPLATE);
    run_apply(tpl_h2);

    /*
     * Metamorphic / oracle route H5: compile the SAME steered text via the
     * default-flag entry point as well.  Both compile paths share
     * post_process_template and parser_shutdown; they differ only in chunk
     * ownership flags, not in whether a well-formed program is accepted.
     * A correct implementation must agree on acceptance (compiled vs
     * rejected) for the two flag modes, because the sentinel/END-matching
     * invariant that governs acceptance does not depend on template
     * constness.  Disagreement here means one flag path kept an unterminated
     * array the other rejected -- exactly the invariant the fix must restore.
     */
    struct lwan_tpl *tpl_def = NULL;
    try {
        tpl_def = lwan_tpl_compile_string(skel, file_list_desc);
    } catch (...) {
        tpl_def = NULL;
    }

    bool const_ok = (tpl_h2 != NULL);
    bool def_ok = (tpl_def != NULL);
    if (const_ok != def_ok) {
        fprintf(stderr,
                "[oracle:flagmode-accept-mismatch] const=%d default=%d for "
                "the same conditional template\n",
                (int)const_ok, (int)def_ok);
        std::abort();
    }

    run_apply(tpl_def);

    if (tpl_def) {
        try {
            lwan_tpl_free(tpl_def);
        } catch (...) {
        }
    }
    if (tpl_h2) {
        try {
            lwan_tpl_free(tpl_h2);
        } catch (...) {
        }
    }
    if (tpl_const) {
        try {
            lwan_tpl_free(tpl_const);
        } catch (...) {
        }
    }

    return (tpl_const || tpl_h2 || tpl_def) ? 1 : 0;
}