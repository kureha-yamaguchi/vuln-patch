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

/*
 * H9: parse_key_value in src/lib/lwan-config.c
 *
 * Root cause (shared with the template crash): a parser trusts the lexer's
 * token sequence to be complete and well-paired at EOF. parse_key_value, after
 * draining the lexeme ring buffer into the key, loops over lex_next() and, on
 * LEXEME_VARIABLE_DEFAULT, calls lex_next() AGAIN trusting a following STRING
 * lexeme to exist. Truncated environment-default syntax ( `k = ${VAR:` ) and
 * other malformed value forms drive that assumption.
 *
 * Route: config_open_for_fuzzing + config_read_line loop (the public config
 * parser entry points). This exercises the lwan-config.c parser, a route no
 * accepted template-fuzzer harness takes.
 *
 * We also keep an anchor into the template compile region so the recorded PoC
 * bytes still have meaning, but the PRIMARY new work is the config parser.
 */

/* ---- descriptor copied from the reference harness so template bytes map ---- */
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
    if (size == 0)
        return 0;

    /*
     * ROUTE 1 (primary, NEW): drive the raw fuzz bytes through the config
     * parser.  We splice the fuzz payload into a key=value construct that
     * reaches parse_key_value's LEXEME_VARIABLE_DEFAULT handling, prepending a
     * fixed header that opens the right dialect ("k = ...") and letting the
     * fuzzer own the value field entirely.  The seed `k = ${HOME:x}\n` lands
     * directly inside the environment-default branch.
     */
    {
        static const char hdr[] = "k = ";
        const size_t hdrlen = sizeof(hdr) - 1;
        /* +1 for a trailing newline, +1 for NUL */
        char *cfg = (char *)malloc(hdrlen + size + 2);
        if (cfg) {
            memcpy(cfg, hdr, hdrlen);
            memcpy(cfg + hdrlen, data, size);
            cfg[hdrlen + size] = '\n';
            cfg[hdrlen + size + 1] = '\0';

            struct config *conf =
                config_open_for_fuzzing((const uint8_t *)cfg,
                                        hdrlen + size + 1);
            if (conf) {
                struct config_line line;
                /* Drain every line; this exercises parse_key_value and the
                 * environment-variable-default lexing on each. */
                int guard = 0;
                while (config_read_line(conf, &line) && guard++ < 100000)
                    ;
                config_close(conf);
            }
            free(cfg);
        }
    }

    /*
     * ROUTE 2 (anchor): keep the PoC's bytes-to-API mapping for the template
     * compiler so the seeded PoC remains meaningful and mutations continue to
     * explore the template parser region as well.
     */
    {
        char *tcopy = (char *)malloc(size + 1);
        if (tcopy) {
            memcpy(tcopy, data, size);
            tcopy[size] = '\0';

            struct lwan_tpl *tpl = lwan_tpl_compile_string_full(
                tcopy, file_list_desc, LWAN_TPL_FLAG_CONST_TEMPLATE);
            if (tpl)
                lwan_tpl_free(tpl);

            free(tcopy);
        }
    }

    return 0;
}