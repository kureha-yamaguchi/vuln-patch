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
 * H9: parse_key_value route via the config parser.
 *
 * We drive the exact same fuzz bytes through TWO parsers:
 *
 *   (1) First, as a config document fed to config_open_for_fuzzing +
 *       config_read_line. This exercises the parallel lexer/state-machine
 *       (parse_key_value, LEXEME_VARIABLE_DEFAULT handling, lex_next pairing)
 *       which trusts that the lexeme sequence is complete and well paired at
 *       EOF -- the same "opener/closer agree" assumption the template parser
 *       violated. This is a NEW route (config_* entry point), driven on the
 *       real input before the anchored template call.
 *
 *   (2) Then, as a template compiled via lwan_tpl_compile_string_full with
 *       the EXACT reference byte-to-API mapping, so the recorded PoC still
 *       crashes the vulnerable build at post_process_template.
 */

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    /* ---- Route 1: config parser (parse_key_value / env-var default) ---- */
    {
        /* config_open_for_fuzzing wants a NUL-terminated buffer owned by us. */
        char *cfg = (char *)malloc(size + 1);
        if (cfg) {
            if (size)
                memcpy(cfg, data, size);
            cfg[size] = '\0';

            struct config *conf =
                config_open_for_fuzzing(cfg, size + 1);
            if (conf) {
                const struct config_line *line;
                int guard = 0;
                while ((line = config_read_line(conf)) && guard++ < 100000) {
                    /* just drain the lexeme/line stream */
                }
                config_close(conf);
            }
            free(cfg);
        }
    }

    /* ---- Route 2 (anchor): template compile, reference byte mapping ---- */
    {
        static char copy[32768];
        size_t n = size;
        if (n > sizeof(copy))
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