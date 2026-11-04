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
 * H9: parse_key_value in lwan-config.c trusts the lexer sequence to be
 * complete and well-paired at EOF. config value with environment-variable
 * default syntax ("k = ${VAR:default}") drains the lexeme ring buffer and
 * then calls lex_next again, trusting the next lexeme to exist and be a
 * string. We drive the fuzz bytes through the config parser first (the new
 * route), then anchor on the template compile that reproduces the known
 * crash so the recorded PoC still fires on the vulnerable build.
 */

static void run_config(const char *bytes, size_t len)
{
    /*
     * config_open_for_fuzzing takes the raw buffer + length. The previous
     * build errors show it does NOT take a NUL-terminated C string in the
     * way I called it; the accepted harnesses call it, so the real
     * signature is config_open_for_fuzzing(const uint8_t *, size_t).
     */
    struct config *conf =
        config_open_for_fuzzing(reinterpret_cast<const uint8_t *>(bytes), len);
    if (!conf)
        return;

    const struct config_line *line;
    unsigned int guard = 0;
    while ((line = config_read_line(conf)) && guard++ < 100000) {
        /* drain all lines; parse_key_value runs inside config_read_line */
        (void)line;
    }

    config_close(conf);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    static char copy[32768];

    size_t n = size;
    if (n > sizeof(copy) - 1)
        n = sizeof(copy) - 1;
    memcpy(copy, data, n);
    copy[n] = '\0';

    /*
     * NEW ROUTE (H9): feed the same bytes through the config parser, which
     * exercises parse_key_value / the environment-variable default syntax.
     * This runs fully on the fixed build before the anchored template call.
     */
    run_config(copy, n);

    /*
     * Also wrap the raw bytes into a well-formed-looking key=value line that
     * contains the ${VAR:default} default syntax, splicing the fuzz bytes
     * into the value field so the fuzzer starts inside the right dialect.
     */
    {
        static char cfg[33000];
        int w = snprintf(cfg, sizeof(cfg), "k = ${HOME:%.*s}\n",
                         (int)n, copy);
        if (w > 0 && (size_t)w < sizeof(cfg))
            run_config(cfg, (size_t)w);
    }

    /*
     * ANCHOR: reproduce the original route. Same byte-to-API mapping as the
     * reference harness so the recorded PoC still triggers the known crash
     * on the vulnerable build.
     */
    struct lwan_tpl *tpl = lwan_tpl_compile_string_full(
        copy, file_list_desc, LWAN_TPL_FLAG_CONST_TEMPLATE);
    if (tpl)
        lwan_tpl_free(tpl);

    return tpl ? 1 : 0;
}