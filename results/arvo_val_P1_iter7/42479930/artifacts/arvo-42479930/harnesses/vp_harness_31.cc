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
 * NEW ROUTE (H9): drive the fuzz bytes through the lwan CONFIG parser,
 * which uses the same lexer/state-machine design as the template parser
 * and the same "lexer sequence is complete and well paired at EOF"
 * assumption in parse_key_value's LEXEME_VARIABLE_DEFAULT handling
 * (`k = ${VAR:default}`). We build the config container in-harness:
 * emit a fixed `key = ${` header that forces the parser into the
 * environment-variable-default branch, then splice the fuzz bytes into
 * the fields that matter so the fuzzer starts inside that dialect.
 *
 * config_open_for_fuzzing(const uint8_t *data, size_t len)
 * config_read_line(struct config *conf) -> const struct config_line *
 */
static void exercise_config(const uint8_t *data, size_t size)
{
    /* Header bytes force the LEXEME_VARIABLE_DEFAULT path inside
     * parse_key_value: "k = ${" followed by fuzzer-controlled bytes
     * that fill the variable name, default value, closing brace and any
     * subsequent lines / tags. The fuzzer owns everything after the
     * fixed prefix. */
    static const char hdr[] = "k = ${";
    const size_t hdrlen = sizeof(hdr) - 1;

    size_t cap = hdrlen + size + 1;
    uint8_t *buf = (uint8_t *)malloc(cap);
    if (!buf)
        return;
    memcpy(buf, hdr, hdrlen);
    if (size)
        memcpy(buf + hdrlen, data, size);
    size_t total = hdrlen + size;

    struct config *conf = config_open_for_fuzzing(buf, total);
    if (conf) {
        const struct config_line *line;
        unsigned guard = 0;
        while ((line = config_read_line(conf)) && guard++ < 100000) {
            /* drain all lines; parse_key_value runs inside here */
        }
        config_close(conf);
    }
    free(buf);

    /* Second pass: splice the fuzz bytes verbatim as a whole config
     * document (no header) so inputs that are themselves config dialects
     * reach the LEXEME_VARIABLE / section-bracket pairing logic too. */
    if (size) {
        struct config *conf2 = config_open_for_fuzzing(data, size);
        if (conf2) {
            const struct config_line *line2;
            unsigned guard2 = 0;
            while ((line2 = config_read_line(conf2)) && guard2++ < 100000) {
            }
            config_close(conf2);
        }
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    /* Route 1 (NEW): config parser / parse_key_value env-default syntax. */
    exercise_config(data, size);

    /* Anchor: keep the reference harness's exact byte-to-API mapping so
     * the recorded PoC still drives the template parser identically. */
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

    return 0;
}