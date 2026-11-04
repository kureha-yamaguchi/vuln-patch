#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

extern "C" {
#include "lwan.h"
#include "lwan-template.h"

enum config_line_type {
    CONFIG_LINE_TYPE_LINE,
    CONFIG_LINE_TYPE_SECTION,
    CONFIG_LINE_TYPE_SECTION_END,
};

struct config_line {
    enum config_line_type type;
    const char *key;
    const char *value;
};

struct config *config_open_for_fuzzing(const uint8_t *data, size_t len);
const struct config_line *config_read_line(struct config *conf);
void config_close(struct config *conf);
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
 * H9 oracle: drive the SAME fuzz bytes through the config parser's
 * parse_key_value environment-variable-default path (lwan-config.c) and
 * assert a relation that any correct lexer/parser must satisfy:
 *   - config_read_line must never return a config_line whose type is
 *     CONFIG_LINE_TYPE_LINE with a NULL key while claiming a non-NULL value,
 *     and SECTION/SECTION_END nesting (open/close pairing) must never go
 *     negative. A negative section depth means a closer was emitted without
 *     a matching opener -- the exact "opener/closer agree" assumption the
 *     template parser violated.
 */
static void run_config_oracle(const uint8_t *data, size_t size)
{
    /* Build a config dialect container in the harness: wrap the fuzz bytes in
     * a key=value / section shape so the parser reaches parse_key_value. */
    static uint8_t cfg[65536];
    size_t n = 0;

    static const char prefix[] = "k = ${";
    if (sizeof(prefix) - 1 + size + 2 >= sizeof(cfg))
        return;

    memcpy(cfg, prefix, sizeof(prefix) - 1);
    n = sizeof(prefix) - 1;
    memcpy(cfg + n, data, size);
    n += size;
    cfg[n++] = '\n';

    struct config *conf = config_open_for_fuzzing(cfg, n);
    if (!conf)
        return;

    const struct config_line *line;
    long depth = 0;
    int guard = 0;
    while ((line = config_read_line(conf)) && guard++ < 100000) {
        switch (line->type) {
        case CONFIG_LINE_TYPE_SECTION:
            depth++;
            break;
        case CONFIG_LINE_TYPE_SECTION_END:
            depth--;
            if (depth < 0) {
                fprintf(stderr,
                        "[oracle:config-section-underflow] SECTION_END "
                        "without matching SECTION (opener/closer disagree)\n");
                std::abort();
            }
            break;
        case CONFIG_LINE_TYPE_LINE:
            /* A LINE with a value but no key is an ill-formed key=value. */
            if (line->value && !line->key) {
                fprintf(stderr,
                        "[oracle:config-line-no-key] value present with "
                        "NULL key\n");
                std::abort();
            }
            break;
        }
    }

    config_close(conf);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    /* ANCHOR: feed the PoC bytes to the template compiler exactly like the
     * reference harness, so the recorded PoC still reaches
     * post_process_template through lwan_tpl_compile_string_full. */
    static char copy[32768];
    size_t clen = size;

    if (clen > sizeof(copy) - 1)
        clen = sizeof(copy) - 1;
    memcpy(copy, data, clen);
    copy[clen] = '\0';

    /* EXPLORE first: drive the same bytes through the config parser's
     * environment-variable-default path (H9) before the anchored call, so on
     * the fixed build the whole config route runs and the fuzzer explores it. */
    run_config_oracle(data, size);

    struct lwan_tpl *tpl = lwan_tpl_compile_string_full(
        copy, file_list_desc, LWAN_TPL_FLAG_CONST_TEMPLATE);
    if (tpl)
        lwan_tpl_free(tpl);

    return tpl ? 1 : 0;
}