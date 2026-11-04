#include <stdint.h>
#include <stdio.h>
#include <string.h>

extern "C" {
#include "lwan.h"
#include "lwan-template.h"
}

#include <cstddef>
#include <cstdlib>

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

/* Walk every line of a config buffer, exercising the value-parsing helpers
 * on each key/value produced by parse_key_value. */
static void drive_config(const uint8_t *buf, size_t len)
{
    struct config *config = config_open_for_fuzzing(buf, len);
    if (!config)
        return;

    const struct config_line *line;
    int lines = 0;
    while ((line = config_read_line(config)) != NULL) {
        if (++lines > 4096)
            break;
        if (line->type == CONFIG_LINE_TYPE_LINE && line->value) {
            volatile bool b = parse_bool(line->value, false);
            volatile int i = parse_int(line->value, 0);
            volatile long l = parse_long(line->value, 0);
            (void)b;
            (void)i;
            (void)l;
            if (line->key) {
                volatile size_t kl = strlen(line->key);
                volatile size_t vl = strlen(line->value);
                (void)kl;
                (void)vl;
            }
        }
    }

    const char *err = config_last_error(config);
    if (err) {
        volatile size_t el = strlen(err);
        (void)el;
    }

    config_close(config);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    static bool initialized;
    static char copy[32768];
    static uint8_t cfgbuf[32768 + 64];

    if (!initialized) {
        initialized = true;
        /* One defined variable so the "value present" branch is reachable too. */
        setenv("LWAN_FUZZ_VAR", "defined_value", 0);
    }

    if (size > sizeof(copy) - 1)
        size = sizeof(copy) - 1;

    /* Route 1: raw bytes as a lwan config file. */
    drive_config(data, size);

    /* Route 2: splice the fuzz bytes after a key/value prefix that puts the
     * lexer inside an environment-variable reference, so truncation at EOF
     * hits parse_key_value's variable/default handling directly. */
    static const char *const prefixes[] = {
        "key = ${",
        "key = $",
        "key = ${LWAN_FUZZ_VAR:",
        "key = ${NOT_DEFINED_VAR:",
        "section {\n  key = ${",
        "section name {\n  key = $",
        "a b c = ${",
        "key = \"",
    };
    if (size > 0) {
        size_t sel = data[0] % (sizeof(prefixes) / sizeof(prefixes[0]));
        const char *pfx = prefixes[sel];
        size_t plen = strlen(pfx);
        size_t tail = size - 1;
        if (plen + tail <= sizeof(cfgbuf)) {
            memcpy(cfgbuf, pfx, plen);
            memcpy(cfgbuf + plen, data + 1, tail);
            drive_config(cfgbuf, plen + tail);
        }
    }

    /* Anchor: same bytes-to-API mapping as the reference template fuzzer. */
    memcpy(copy, data, size);
    copy[size] = '\0';

    struct lwan_tpl *tpl = lwan_tpl_compile_string_full(
        copy, file_list_desc, LWAN_TPL_FLAG_CONST_TEMPLATE);
    if (tpl)
        lwan_tpl_free(tpl);

    return 0;
}