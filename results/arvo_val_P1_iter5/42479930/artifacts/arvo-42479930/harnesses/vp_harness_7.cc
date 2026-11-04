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

/*
 * H5: parser_shutdown / end-of-input states other than `?`.
 *
 * The root cause is that parser_shutdown treats a NULL lexeme (lex_next
 * returned NULL at EOF) as success and then runs post_process_template on
 * whatever chunks exist, even when ACTION_LAST was never emitted.  The PoC
 * exercised the `?` (var-not-empty) branch; here we steer the parser into
 * the OTHER end-of-input states:
 *
 *   - partial-template includes:   {{>name}}   (slash/include handler)
 *   - bare closing tag at EOF:      {{/rel_path}}
 *   - negated / iteration openers:  {{^rel_path?}} / {{#file_list}}
 *
 * We splice the fuzzer's bytes as the IDENTIFIER inside a container we build
 * in the harness, so the fuzzer starts inside the right dialect instead of
 * having to rediscover the `{{...}}` framing from the PoC.  The raw (data,size)
 * is also compiled directly so the recorded PoC remains a valid seed.
 *
 * Oracle: a correct compiler is deterministic for identical input.  We compile
 * the same bytes twice (with the same flags) and require the two results to
 * agree on success/failure.  Any disagreement indicates state leaked across a
 * compile that touched a non-sentinel-terminated chunk array.
 */

static const char *container_prefix(unsigned sel)
{
    switch (sel % 6u) {
    case 0: return "{{>";      /* partial include opener */
    case 1: return "{{/";      /* bare closing tag */
    case 2: return "{{^";      /* negated */
    case 3: return "{{#";      /* iteration opener */
    case 4: return "{{{";      /* quoted/escaped variable */
    default: return "{{";      /* plain variable / `?` passthrough */
    }
}

static const char *container_suffix(unsigned sel)
{
    switch (sel % 6u) {
    case 0: return "}}";
    case 1: return "}}";
    case 2: return "?}}";
    case 3: return "}}";
    case 4: return "}}}";
    default: return "}}";
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 1)
        return 0;

    /* Carve one selector byte that chooses the container dialect; it is NOT
     * clamped to a safe value -- the fuzzer owns the full range. */
    unsigned sel = data[0];
    const uint8_t *body = data + 1;
    size_t body_len = size - 1;

    /* --- Route A: anchor.  Drive the raw bytes through the public API the
     * same way the reference harness does (keeps the PoC a valid seed). --- */
    {
        static char raw[32768];
        size_t n = body_len;
        if (n > sizeof(raw) - 1)
            n = sizeof(raw) - 1;
        /* Use the full original (data,size) framing so the PoC replays. */
        size_t m = size;
        if (m > sizeof(raw) - 1)
            m = sizeof(raw) - 1;
        memcpy(raw, data, m);
        raw[m] = '\0';

        struct lwan_tpl *tpl =
            lwan_tpl_compile_string_full(raw, file_list_desc,
                                         LWAN_TPL_FLAG_CONST_TEMPLATE);
        if (tpl)
            lwan_tpl_free(tpl);
    }

    /* --- Route B: NEW route.  Build the container in the harness so the
     * parser enters the include / closing / iteration / quote end-of-input
     * states, ending EXACTLY at the closing `}}` with no trailing text so no
     * ACTION_LAST is forced after the opener. --- */
    {
        const char *pre = container_prefix(sel);
        const char *suf = container_suffix(sel);
        size_t pre_len = strlen(pre);
        size_t suf_len = strlen(suf);

        if (body_len > 16384)
            body_len = 16384;

        size_t total = pre_len + body_len + suf_len;
        char *tmpl = (char *)malloc(total + 1);
        if (!tmpl)
            return 0;

        char *p = tmpl;
        memcpy(p, pre, pre_len);      p += pre_len;
        memcpy(p, body, body_len);    p += body_len;
        memcpy(p, suf, suf_len);      p += suf_len;
        *p = '\0';

        /* Compile with flags 0 ... */
        struct lwan_tpl *t0 =
            lwan_tpl_compile_string_full(tmpl, file_list_desc, (enum lwan_tpl_flag)0);
        bool ok0 = (t0 != NULL);
        if (t0)
            lwan_tpl_free(t0);

        /* ... and again with the same input + same flags.  Determinism oracle. */
        struct lwan_tpl *t0b =
            lwan_tpl_compile_string_full(tmpl, file_list_desc, (enum lwan_tpl_flag)0);
        bool ok0b = (t0b != NULL);
        if (t0b)
            lwan_tpl_free(t0b);

        if (ok0 != ok0b) {
            fprintf(stderr,
                    "[oracle:compile-determinism] same input gave "
                    "success=%d then success=%d\n",
                    (int)ok0, (int)ok0b);
            std::abort();
        }

        /* Also compile via the CONST-template path -- a different flag option
         * set into the same region. */
        struct lwan_tpl *tc =
            lwan_tpl_compile_string_full(tmpl, file_list_desc,
                                         LWAN_TPL_FLAG_CONST_TEMPLATE);
        if (tc)
            lwan_tpl_free(tc);

        free(tmpl);
    }

    return 0;
}