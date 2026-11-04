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
 * Harness for H4: post_process_template reached via the SIBLING public entry
 * point lwan_tpl_compile_string() (no flags / non-const-template mode), which
 * no accepted harness calls, instead of lwan_tpl_compile_string_full() with
 * LWAN_TPL_FLAG_CONST_TEMPLATE.
 *
 * Route divergence:
 *   - Different public API: lwan_tpl_compile_string (not _full).
 *   - Different template-flag path: no LWAN_TPL_FLAG_CONST_TEMPLATE, which
 *     changes chunk layout / FLAGS_NO_FREE handling around the
 *     post_process_template rewrite of chunk->data (the ACTION_VARIABLE
 *     branch this H4 is about).
 *
 * H4 focus: mix quoted / plain variable chunks with mismatched section tags
 * so the ACTION_VARIABLE branch dereferences chunk->data as a
 * lwan_var_descriptor while a mismatched section leaves chunks whose data
 * type does not match their action.
 *
 * We build a "container" around the fuzz bytes: fixed structural template
 * fragments that force variable + mismatched-section branches, with the fuzz
 * bytes spliced into the identifier/body fields so libFuzzer mutates the
 * controlling region without having to rediscover the dialect. The recorded
 * PoC still flows through as a valid seed (its bytes land in the splice slot).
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
    /* Carve one control byte that selects how the fuzz bytes are wrapped so
     * the fuzzer can steer between several H4 variants without clamping. */
    uint8_t mode = size ? data[0] : 0;
    const uint8_t *body = size ? data + 1 : data;
    size_t body_len = size ? size - 1 : 0;

    /* 1) Anchor: feed the raw fuzz bytes straight through the sibling entry
     *    point lwan_tpl_compile_string (new route). The PoC seed lands here
     *    unmodified, so it remains a valid seed; the crash it finds will have
     *    a crash stack that enters post_process_template through
     *    lwan_tpl_compile_string -> lwan_tpl_compile_string_full, a path no
     *    accepted harness walks. */
    {
        char *raw = (char *)malloc(body_len + 1);
        if (raw) {
            if (body_len)
                memcpy(raw, body, body_len);
            raw[body_len] = '\0';

            struct lwan_tpl *t =
                lwan_tpl_compile_string(raw, file_list_desc);
            if (t)
                lwan_tpl_free(t);
            free(raw);
        }
    }

    /* 2) Container splice: wrap the fuzz bytes in H4-shaped structural
     *    fragments that force the ACTION_VARIABLE branch to run next to
     *    mismatched sections. The wrapper varies with `mode` so the fuzzer
     *    can reach several variants. We keep the whole mode range live. */
    {
        /* Build: a plain variable, a quoted variable, a mismatched/opened
         * section whose identifier is the fuzz bytes, and a close tag that
         * may or may not agree with it. This drives quoted/plain variable
         * chunks mixed with mismatched sections (H4). */
        static const char *openers[] = {
            "{{rel_path}}{{{rel_path}}}{{",     /* plain + quoted + open sec */
            "{{file_list.name}}{{",             /* variable outside iter + open */
            "{{^rel_path?}}{{rel_path}}{{",     /* negated not-empty + var + open */
            "{{#file_list}}{{file_list.name}}{{", /* iter open + var + open */
        };
        static const char *closers[] = {
            "?}}{{rel_path}}{{/rel_path}}",     /* not-empty opener, plain close */
            "#}}{{{full_path}}}{{/rel_path}}",  /* iter marker, quoted var, close */
            "}}{{/rel_path}}{{readme}}",        /* bare open, close, trailing var */
            "^}}{{/file_list}}",                /* negated marker, iter close */
        };

        unsigned oi = mode % (sizeof(openers) / sizeof(openers[0]));
        unsigned ci = (mode / 4) % (sizeof(closers) / sizeof(closers[0]));

        const char *opener = openers[oi];
        const char *closer = closers[ci];

        size_t open_len = strlen(opener);
        size_t close_len = strlen(closer);

        /* Cap the spliced identifier body so each exec stays cheap. */
        size_t id_len = body_len;
        if (id_len > 4096)
            id_len = 4096;

        size_t total = open_len + id_len + close_len;
        char *tpl = (char *)malloc(total + 1);
        if (tpl) {
            char *p = tpl;
            memcpy(p, opener, open_len);
            p += open_len;
            if (id_len) {
                memcpy(p, body, id_len);
                p += id_len;
            }
            memcpy(p, closer, close_len);
            p += close_len;
            *p = '\0';

            /* Drive the spliced template through BOTH flag modes to exercise
             * the differing chunk-layout / FLAGS_NO_FREE handling in the
             * post_process_template ACTION_VARIABLE rewrite. */
            struct lwan_tpl *t1 =
                lwan_tpl_compile_string(tpl, file_list_desc);
            if (t1)
                lwan_tpl_free(t1);

            struct lwan_tpl *t2 = lwan_tpl_compile_string_full(
                tpl, file_list_desc, LWAN_TPL_FLAG_CONST_TEMPLATE);
            if (t2)
                lwan_tpl_free(t2);

            free(tpl);
        }
    }

    return 0;
}