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
 * NEW ROUTE (H9): drive the fuzz bytes through the lwan config parser's
 * key=value with environment-variable-default syntax (parse_key_value in
 * src/lib/lwan-config.c). This parser shares the lexer/state-machine design
 * and the same "lexer sequence is complete and well paired at EOF"
 * assumption that post_process_template violates. We wrap the raw fuzz
 * bytes inside a config line that forces the LEXEME_VARIABLE_DEFAULT path
 * (`key = ${...}`), then drain the config_read_line loop.
 *
 * After exercising that distinct parser path we ALSO run the anchored
 * template compile with the reference harness's exact byte-to-API mapping,
 * so the recorded PoC still reaches the original crash site on the
 * vulnerable build, while on the fixed build the config route is explored.
 */
static void exercise_config(const uint8_t *data, size_t size)
{
    /*
     * Build a config buffer in the harness. The fixed header makes the
     * config parser take the key=value / variable-default branch:
     *   "<fuzz-key> = ${<fuzz-bytes-as-var-and-default>"
     * The fuzz bytes are spliced into the value field where the
     * environment-variable default syntax `${VAR:default}` is lexed.
     */
    static const char prefix[] = "k = ${";
    size_t total = sizeof(prefix) - 1 + size + 1 /* newline */;
    uint8_t *buf = (uint8_t *)malloc(total);
    if (!buf)
        return;

    memcpy(buf, prefix, sizeof(prefix) - 1);
    memcpy(buf + sizeof(prefix) - 1, data, size);
    buf[total - 1] = '\n';

    struct config *conf = config_open_for_fuzzing(buf, total);
    if (conf) {
        const struct config_line *line;
        int guard = 0;
        while ((line = config_read_line(conf)) && guard++ < 100000) {
            /* just drain; the parser does the interesting work */
        }
        config_close(conf);
    }

    free(buf);

    /*
     * Second config shape: feed the raw bytes verbatim so a mutation that
     * itself contains `${VAR:` or a truncated `${` form lands directly in
     * the lexer without our wrapping, reaching parse_key_value via a
     * different lexeme sequence.
     */
    if (size) {
        struct config *conf2 = config_open_for_fuzzing(data, size);
        if (conf2) {
            const struct config_line *line2;
            int guard2 = 0;
            while ((line2 = config_read_line(conf2)) && guard2++ < 100000) {
            }
            config_close(conf2);
        }
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    /* NEW ROUTE first: drive the fuzz bytes into the config parser. */
    exercise_config(data, size);

    /* ANCHOR: reference harness byte-to-API mapping, unchanged. */
    static char copy[32768];
    struct lwan_tpl *tpl;

    size_t n = size;
    if (n > sizeof(copy) - 1)
        n = sizeof(copy) - 1;
    memcpy(copy, data, n);
    copy[n] = '\0';

    tpl = lwan_tpl_compile_string_full(copy, file_list_desc,
                                       LWAN_TPL_FLAG_CONST_TEMPLATE);
    if (tpl)
        lwan_tpl_free(tpl);

    return tpl ? 1 : 0;
}