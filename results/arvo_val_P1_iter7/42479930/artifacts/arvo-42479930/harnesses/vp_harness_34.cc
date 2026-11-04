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
 * Route 1 (new evidence): drive the SAME fuzz bytes through the lwan config
 * parser, exercising parse_key_value's env-variable-default lexer path
 * (H9). We build a config container in-harness: prepend a `k = ` key so the
 * fuzzer bytes become the VALUE, which is where LEXEME_VARIABLE /
 * LEXEME_VARIABLE_DEFAULT ($VAR / ${VAR:default}) are parsed. We then assert
 * invariants about the line stream that no sanitizer checks.
 */
static void exercise_config(const uint8_t *data, size_t size)
{
    /* Header bytes that steer the config lexer into key=value parsing. */
    static const char prefix[] = "k = ";
    const size_t plen = sizeof(prefix) - 1;

    size_t cap = plen + size + 2;
    uint8_t *buf = (uint8_t *)malloc(cap);
    if (!buf)
        return;

    memcpy(buf, prefix, plen);
    if (size)
        memcpy(buf + plen, data, size);
    buf[plen + size] = '\n';
    size_t total = plen + size + 1;

    struct config *conf = config_open_for_fuzzing(buf, total);
    if (conf) {
        const struct config_line *line;
        unsigned long guard = 0;

        while ((line = config_read_line(conf)) && guard++ < 200000) {
            switch (line->type) {
            case CONFIG_LINE_TYPE_LINE:
                /* Oracle: a key/value line must expose both fields. */
                if (line->key == NULL || line->value == NULL) {
                    fprintf(stderr,
                            "[oracle:config-line-null] key/value line has a "
                            "NULL field (key=%p value=%p)\n",
                            (const void *)line->key,
                            (const void *)line->value);
                    std::abort();
                }
                break;
            case CONFIG_LINE_TYPE_SECTION:
                if (line->key == NULL) {
                    fprintf(stderr,
                            "[oracle:config-section-null] section line has a "
                            "NULL name\n");
                    std::abort();
                }
                break;
            case CONFIG_LINE_TYPE_SECTION_END:
                break;
            }
        }

        if (guard >= 200000) {
            fprintf(stderr,
                    "[oracle:config-nonterminating] config_read_line did not "
                    "terminate on bounded input\n");
            std::abort();
        }

        config_close(conf);
    }

    free(buf);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    /* New route first: push the same bytes through the config parser. */
    exercise_config(data, size);

    /* Anchor: reproduce the template byte-to-API mapping exactly. */
    static char copy[32768];
    struct lwan_tpl *tpl;
    size_t n = size;

    if (n > sizeof(copy))
        n = sizeof(copy) - 1;
    memcpy(copy, data, n);
    copy[n] = '\0';

    tpl = lwan_tpl_compile_string_full(copy, file_list_desc,
                                       LWAN_TPL_FLAG_CONST_TEMPLATE);
    if (tpl)
        lwan_tpl_free(tpl);

    return 0;
}