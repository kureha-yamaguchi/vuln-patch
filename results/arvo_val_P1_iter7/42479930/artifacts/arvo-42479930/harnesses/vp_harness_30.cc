#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>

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
 * Drive the same fuzz bytes through the lwan-config parser's
 * key=value / ${VAR:default} path (H9: parse_key_value).  We build a
 * config dialect container in the harness: a "key = " prefix followed
 * by the fuzz bytes spliced into the VALUE field, where the
 * ${NAME:default} environment-variable-default syntax is parsed by
 * parse_key_value via lex_next.  The fuzzer owns the value bytes and
 * can produce truncated defaults such as "k = ${HOME:" to probe the
 * "trust the next lexeme to exist" assumption.
 *
 * This runs BEFORE the anchored template compile, so on the fixed
 * build the whole config route is explored; on the vulnerable build it
 * runs first too.
 */
static size_t drain_config(const uint8_t *data, size_t size)
{
    /* container: "key = " + fuzz value bytes + newline */
    static const char prefix[] = "key = ";
    size_t plen = sizeof(prefix) - 1;
    size_t total = plen + size + 1;

    uint8_t *buf = (uint8_t *)malloc(total);
    if (!buf)
        return 0;

    memcpy(buf, prefix, plen);
    if (size)
        memcpy(buf + plen, data, size);
    buf[plen + size] = '\n';

    struct config *conf = config_open_for_fuzzing(buf, total);
    size_t lines = 0;
    if (conf) {
        const struct config_line *line;
        int guard = 0;
        while ((line = config_read_line(conf)) && guard++ < 100000)
            lines++;
        config_close(conf);
    }

    free(buf);
    return lines;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    /* ---- NEW ROUTE: H9 config key=value / ${VAR:default} ---- */
    size_t first = drain_config(data, size);

    /* Metamorphic oracle: parsing the identical container twice must
     * yield the identical number of config lines.  Any divergence means
     * the config parser's state leaked across invocations or its
     * lexeme/section pairing walked off the buffer non-deterministically
     * (the same opener/closer-agreement assumption H9 shares with the
     * template crash). */
    size_t second = drain_config(data, size);
    if (first != second) {
        fprintf(stderr,
                "[oracle:config_read_line_nondeterministic] %zu vs %zu\n",
                first, second);
        abort();
    }

    /* ---- ANCHOR: reproduce the PoC path exactly (reference mapping) ---- */
    static char copy[32768];
    size_t n = size;
    if (n > sizeof(copy))
        n = sizeof(copy) - 1;
    memcpy(copy, data, n);
    copy[n] = '\0';

    struct lwan_tpl *tpl =
        lwan_tpl_compile_string_full(copy, file_list_desc,
                                     LWAN_TPL_FLAG_CONST_TEMPLATE);
    if (tpl)
        lwan_tpl_free(tpl);

    return tpl ? 1 : 0;
}