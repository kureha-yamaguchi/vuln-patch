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
 * H1: drive post_process_template's ACTION_START_ITER branch.
 *
 * The crash root cause is that post_process_template walks the chunk array
 * with an unbounded `chunk++` assuming an ACTION_LAST sentinel always exists
 * and that every opener has a matching close before it. The ACTION_START_ITER
 * branch (iteration block, {{#file_list}}) runs the identical unbounded scan
 * but matches on a stored start index, not on data pointer equality like the
 * not-empty branch. A truncated / mismatched iteration template can leave the
 * array unterminated and make the index-matching scan run off the end.
 *
 * We build iteration-flavoured templates in-harness: the sigil byte '#'
 * (start iter) or '^' (negate) or '/' (close), spliced against the sequence
 * variable name "file_list", with the opener/closer presence and the trailing
 * "}}" controlled by carved bytes. The fuzzer owns the rest of the text.
 *
 * NEW ROUTE: in addition to the anchored compile, we run an idempotence
 * oracle (two compiles of the same bytes must agree on success/failure) --
 * a relation true of any correct implementation, which no sanitizer checks,
 * and which catches a fix that only suppressed the OOB read symptom while
 * leaving the parser in a nondeterministic/inconsistent terminal state.
 */

static int compile_ok(const char *s, enum lwan_tpl_flag flags)
{
    struct lwan_tpl *tpl = lwan_tpl_compile_string_full(s, file_list_desc, flags);
    int ok = tpl ? 1 : 0;
    if (tpl)
        lwan_tpl_free(tpl);
    return ok;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    /* First byte selects which iteration-flavoured container to build around
     * the fuzz payload. The remaining bytes are the raw template body so the
     * recorded PoC (and its mutations) still flow through unchanged in mode 0. */
    if (size < 1)
        return 0;

    uint8_t mode = data[0];
    const uint8_t *body = data + 1;
    size_t body_len = size - 1;

    /* Build the template text into a heap buffer, NUL terminated, never
     * assuming `data` is terminated. */
    static const char seq[] = "file_list";
    size_t cap = body_len + 128;
    char *buf = (char *)malloc(cap + 1);
    if (!buf)
        return 0;

    size_t n = 0;
    switch (mode & 0x7) {
    case 0:
        /* Anchor mode: pass the fuzz body through verbatim (keeps the PoC's
         * bytes-to-API mapping intact so the seed still triggers). */
        memcpy(buf, body, body_len);
        n = body_len;
        break;
    case 1:
        /* Open an iteration block, then splice the fuzz body, no closer:
         * {{#file_list}}<body>  -- unterminated iteration, START_ITER scan. */
        n += (size_t)snprintf(buf + n, cap + 1 - n, "{{#%s}}", seq);
        if (n < cap) {
            size_t take = body_len < cap - n ? body_len : cap - n;
            memcpy(buf + n, body, take);
            n += take;
        }
        break;
    case 2:
        /* Opener with a MISMATCHED closer name (different sequence/variable):
         * {{#file_list}}<body>{{/rel_path}}  -- close symbol/name differs. */
        n += (size_t)snprintf(buf + n, cap + 1 - n, "{{#%s}}", seq);
        if (n < cap) {
            size_t take = body_len < cap - n ? body_len : cap - n;
            memcpy(buf + n, body, take);
            n += take;
        }
        n += (size_t)snprintf(buf + n, cap + 1 - n, "{{/rel_path}}");
        break;
    case 3:
        /* Nested iteration openers sharing the same sequence, body in between,
         * single closer -- unbalanced nesting, index-matching scan. */
        n += (size_t)snprintf(buf + n, cap + 1 - n, "{{#%s}}{{#%s}}", seq, seq);
        if (n < cap) {
            size_t take = body_len < cap - n ? body_len : cap - n;
            memcpy(buf + n, body, take);
            n += take;
        }
        n += (size_t)snprintf(buf + n, cap + 1 - n, "{{/%s}}", seq);
        break;
    case 4:
        /* Negated not-empty opener followed by the fuzz body (H2-adjacent, but
         * routed here to vary the FLAGS_NEGATE terminal state). */
        n += (size_t)snprintf(buf + n, cap + 1 - n, "{{^%s?}}", "rel_path");
        if (n < cap) {
            size_t take = body_len < cap - n ? body_len : cap - n;
            memcpy(buf + n, body, take);
            n += take;
        }
        break;
    case 5:
        /* Carved sigil: let the fuzzer pick the opener sigil byte from the
         * body so it can explore '#', '^', '/', '?' freely against the seq
         * name, ending exactly at "}}". */
        if (body_len >= 1) {
            char sig = (char)body[0];
            n += (size_t)snprintf(buf + n, cap + 1 - n, "{{%c%s}}", sig, seq);
            size_t rest = body_len - 1;
            if (n < cap && rest) {
                size_t take = rest < cap - n ? rest : cap - n;
                memcpy(buf + n, body + 1, take);
                n += take;
            }
        } else {
            n += (size_t)snprintf(buf + n, cap + 1 - n, "{{#%s}}", seq);
        }
        break;
    case 6:
        /* Iteration over sub-field access ({{#file_list}}{{name}}) truncated:
         * exercises symtab-pushed descriptor then an unterminated close. */
        n += (size_t)snprintf(buf + n, cap + 1 - n, "{{#%s}}{{name}}", seq);
        if (n < cap) {
            size_t take = body_len < cap - n ? body_len : cap - n;
            memcpy(buf + n, body, take);
            n += take;
        }
        break;
    default:
        /* Opener then closer with the fuzz body as a trailing suffix after the
         * close -- ends past "}}" to vary EOF-vs-NULL lexer termination. */
        n += (size_t)snprintf(buf + n, cap + 1 - n, "{{#%s}}{{/%s}}", seq, seq);
        if (n < cap) {
            size_t take = body_len < cap - n ? body_len : cap - n;
            memcpy(buf + n, body, take);
            n += take;
        }
        break;
    }

    if (n > cap)
        n = cap;
    buf[n] = '\0';

    /* Choose template flags from a carved bit so we also drive the
     * non-CONST ownership path (different chunk flags / free behaviour around
     * the same unterminated array). */
    enum lwan_tpl_flag flags =
        (mode & 0x80) ? LWAN_TPL_FLAG_CONST_TEMPLATE
                      : (enum lwan_tpl_flag)0;

    int first = -1, second = -1;
    try {
        /* Anchored call into post_process_template via the START_ITER branch. */
        first = compile_ok(buf, flags);

        /* Oracle: compilation is a pure function of (text, flags). Compiling
         * the identical bytes a second time must reach the same verdict. A
         * disagreement means the parser left behind inconsistent state on the
         * first pass (e.g. a sentinel/array shape that depends on prior heap
         * contents) -- exactly the kind of latent inconsistency a symptom-only
         * fix would leave behind. */
        second = compile_ok(buf, flags);
    } catch (...) {
        free(buf);
        return 0;
    }

    if (first != second) {
        fprintf(stderr,
                "[oracle:tpl-compile-determinism] same template, same flags, "
                "disagreeing compile result: %d vs %d\n",
                first, second);
        std::abort();
    }

    free(buf);
    return first;
}