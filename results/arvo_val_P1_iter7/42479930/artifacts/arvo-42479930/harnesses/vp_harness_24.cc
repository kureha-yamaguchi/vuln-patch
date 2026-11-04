#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

extern "C" {
#include "lwan.h"
#include "lwan-template.h"
#include "lwan-config.h"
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
 * H9: drive the raw fuzz bytes into the CONFIG parser
 * (config_open_for_fuzzing + config_read_line loop), which reaches
 * parse_key_value and its LEXEME_VARIABLE_DEFAULT handling -- the parallel
 * site that assumes the lexer sequence is complete/well-paired at EOF.
 *
 * This is a genuinely different route into the region: a different public
 * entry point (config parser) exercising the same "opener/closer agree" /
 * "lexer sequence complete" assumption that post_process_template violates.
 *
 * The template path (the PoC anchor) still runs too, so the recorded PoC
 * continues to reach the known crash on the vulnerable build.
 */
extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    /* ---- Route A (new): config parser dialect (H9 / parse_key_value) ---- */
    {
        /*
         * Build the config container in-harness: wrap the fuzz bytes inside a
         * "key = ${VAR...}" shape so that the lexer emits LEXEME_VARIABLE /
         * LEXEME_VARIABLE_DEFAULT and parse_key_value drains the ring buffer
         * and calls lex_next again trusting the next lexeme exists.
         *
         * We splice the fuzz bytes directly into the value field so libFuzzer
         * owns the controlling bytes (variable name, ':' default marker,
         * truncation at EOF), not clamped to safe values.
         */
        static const char prefix[] = "k = ${";
        size_t plen = sizeof(prefix) - 1;
        uint8_t *cfg = (uint8_t *)malloc(plen + size + 1);
        if (cfg) {
            memcpy(cfg, prefix, plen);
            if (size)
                memcpy(cfg + plen, data, size);
            cfg[plen + size] = '\n';
            size_t total = plen + size + 1;

            struct config *conf = config_open_for_fuzzing(cfg, total);
            if (conf) {
                const struct config_line *line;
                int guard = 0;
                while ((line = config_read_line(conf)) && guard++ < 100000) {
                    /* just drain; parse_key_value runs inside the lexer loop */
                }
                config_close(conf);
            }
            free(cfg);
        }
    }

    /* ---- Route A2 (new): feed the raw bytes verbatim to the config parser.
     * Lets the fuzzer discover section bracket / key=value / variable-default
     * malformations without the wrapping prefix shaping them. ---- */
    {
        uint8_t *raw = (uint8_t *)malloc(size + 1);
        if (raw) {
            if (size)
                memcpy(raw, data, size);
            raw[size] = '\n';
            struct config *conf2 = config_open_for_fuzzing(raw, size + 1);
            if (conf2) {
                const struct config_line *line2;
                int guard2 = 0;
                while ((line2 = config_read_line(conf2)) && guard2++ < 100000) {
                }
                config_close(conf2);
            }
            free(raw);
        }
    }

    /* ---- Anchor: keep the reference harness byte-to-API mapping for the
     * template path so the recorded PoC still reaches the known site. ---- */
    {
        static char copy[32768];
        size_t n = size;
        if (n > sizeof(copy) - 1)
            n = sizeof(copy) - 1;
        memcpy(copy, data, n);
        copy[n] = '\0';

        struct lwan_tpl *tpl = lwan_tpl_compile_string_full(
            copy, file_list_desc, LWAN_TPL_FLAG_CONST_TEMPLATE);
        if (tpl)
            lwan_tpl_free(tpl);
    }

    return 0;
}