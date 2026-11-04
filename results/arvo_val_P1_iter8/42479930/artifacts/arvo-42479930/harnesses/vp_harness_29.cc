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

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    /* ----- Anchor: feed the raw fuzz bytes verbatim as a NUL-terminated
     * template through the public compile API, exactly as the reference
     * harness maps bytes->API. This keeps the recorded PoC a valid seed. */
    static char copy[32768];
    size_t n = size;
    if (n > sizeof(copy) - 1)
        n = sizeof(copy) - 1;
    memcpy(copy, data, n);
    copy[n] = '\0';

    /* NEW ROUTE: compile via the non-CONST wrapper first.
     * lwan_tpl_compile_string uses default (non CONST_TEMPLATE) flags, a
     * different ownership/flag path into parse_string -> parser_shutdown ->
     * post_process_template than the reference harness ever takes. Driving
     * the H2-shaped bytes through here reaches the same unbounded chunk scan
     * with different chunk flags. */
    {
        struct lwan_tpl *tpl = lwan_tpl_compile_string(copy, file_list_desc);
        if (tpl)
            lwan_tpl_free(tpl);
    }

    /* ----- H2 variant construction: build a negated / nested not-empty
     * conditional container around fuzzer-controlled identifier and body
     * fields, so the fuzzer starts inside the right dialect. The sigil byte
     * selects which flavour of opener drives post_process_template's
     * matching scan ({{^x?}}, nested {{x?}}{{y?}}, trailing-open, etc). */
    if (size >= 1) {
        unsigned char sel = data[0];

        /* Candidate variable names that resolve in the descriptor table so
         * symtab lookups succeed and chunks are actually emitted. The two
         * string vars rel_path and readme are required by the H2 brief. */
        static const char *vars[] = {"rel_path", "readme", "full_path"};
        const char *a = vars[(data[0] >> 0) % 3];
        const char *b = vars[size >= 2 ? (data[1] % 3) : 1];

        /* The remaining bytes become a free-form body spliced between the
         * opener and (maybe) closer, so the fuzzer can inject more sigils,
         * truncation, extra {{...}} etc. */
        const uint8_t *body = (size >= 2) ? data + 2 : (const uint8_t *)"";
        size_t body_len = (size >= 2) ? size - 2 : 0;

        static char tmpl[32768];
        int off = 0;
        int cap = (int)sizeof(tmpl) - 1;

        switch (sel & 0x7) {
        case 0:
            /* negated not-empty opener, closer present but may not match */
            off += snprintf(tmpl + off, cap - off, "{{^%s?}}", a);
            break;
        case 1:
            /* nested not-empty conditionals on different vars */
            off += snprintf(tmpl + off, cap - off, "{{%s?}}{{%s?}}", a, b);
            break;
        case 2:
            /* trailing open not-empty, no closer */
            off += snprintf(tmpl + off, cap - off, "{{%s?}}", a);
            break;
        case 3:
            /* opener with a mismatched closer name */
            off += snprintf(tmpl + off, cap - off, "{{%s?}}", a);
            break;
        case 4:
            /* negated + nested */
            off += snprintf(tmpl + off, cap - off, "{{^%s?}}{{%s?}}", a, b);
            break;
        case 5:
            /* iteration opener mixed with not-empty (exercise scan) */
            off += snprintf(tmpl + off, cap - off, "{{#file_list}}{{%s?}}", a);
            break;
        case 6:
            /* two openers on the same var -> matching-by-data ambiguity */
            off += snprintf(tmpl + off, cap - off, "{{%s?}}{{%s?}}", a, a);
            break;
        default:
            off += snprintf(tmpl + off, cap - off, "{{^%s?}}", a);
            break;
        }

        if (off < 0)
            off = 0;

        /* splice the fuzzer-owned body */
        {
            size_t avail = (size_t)(cap - off);
            size_t take = body_len < avail ? body_len : avail;
            memcpy(tmpl + off, body, take);
            off += (int)take;
        }

        /* For half the selectors append an explicit closer so the fuzzer can
         * reach both the matched-end and the missing-sentinel paths; leave
         * the trailing-open selectors unterminated. */
        if ((sel & 0x7) != 2 && (sel & 0x7) != 1) {
            const char *closer = (sel & 0x7) == 3 ? b : a;
            off += snprintf(tmpl + off, cap - off, "{{/%s}}", closer);
            if (off > cap)
                off = cap;
        }

        tmpl[off] = '\0';

        /* Drive the constructed H2 variant through the anchored public
         * compile API (CONST flags, the original PoC's mode). This is where
         * post_process_template's unbounded chunk++ scan runs on the
         * negated/nested conditional shapes. */
        struct lwan_tpl *tpl2 =
            lwan_tpl_compile_string_full(tmpl, file_list_desc,
                                         LWAN_TPL_FLAG_CONST_TEMPLATE);
        if (tpl2)
            lwan_tpl_free(tpl2);

        /* Also run the same constructed variant through the non-CONST
         * wrapper to cover the differing ownership/flag path. */
        struct lwan_tpl *tpl3 = lwan_tpl_compile_string(tmpl, file_list_desc);
        if (tpl3)
            lwan_tpl_free(tpl3);
    }

    return 0;
}