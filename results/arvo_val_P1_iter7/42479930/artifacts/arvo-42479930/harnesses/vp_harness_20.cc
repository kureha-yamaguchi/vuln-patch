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
 * H9: parse_key_value in lwan-config.c — the parallel parser that drains the
 * lexeme ring buffer and trusts the lexer sequence to be complete and well
 * paired at EOF, exactly the "opener/closer agree" assumption the template
 * parser violated. We drive the raw fuzz bytes through the config lexer/parser
 * via config_open_for_fuzzing + config_read_line first (NEW ROUTE), then feed
 * the SAME bytes to the template compiler exactly as the reference harness does
 * so the recorded PoC still reaches post_process_template.
 */

static void run_config(const uint8_t *data, size_t size)
{
    /* config_open_for_fuzzing takes an in-memory buffer; copy fuzz bytes. */
    char *buf = (char *)malloc(size + 1);
    if (!buf)
        return;
    memcpy(buf, data, size);
    buf[size] = '\0';

    struct config *conf = config_open_for_fuzzing(buf, size + 1);
    if (conf) {
        const struct config_line *line;
        unsigned long guard = 0;
        while ((line = config_read_line(conf)) && guard++ < 100000) {
            /* exercise the config_line fields the parser populated */
            switch (line->type) {
            case CONFIG_LINE_TYPE_LINE:
            case CONFIG_LINE_TYPE_SECTION:
            case CONFIG_LINE_TYPE_SECTION_END:
                (void)line->key;
                (void)line->value;
                break;
            default:
                break;
            }
        }
        config_close(conf);
    }

    free(buf);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    /* NEW ROUTE first: drive the same bytes through the config parser (H9). */
    run_config(data, size);

    /* ANCHOR: feed the bytes to the template compiler exactly like the
     * reference harness so the recorded PoC reaches post_process_template. */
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

    return tpl ? 1 : 0;
}