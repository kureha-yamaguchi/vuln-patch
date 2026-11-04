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

/* Drive the lwan configuration parser (parallel lex_next/state-machine
 * design to the template parser) over the same bytes.  Unbalanced
 * section openers/closers are exactly the "opener and closer agree"
 * assumption that the template parser violated. */
static void drive_config(const uint8_t *buf, size_t len)
{
    struct config *config = config_open_for_fuzzing(buf, len);
    if (!config)
        return;

    const struct config_line *line;
    long depth = 0;
    size_t sink = 0;
    unsigned iterations = 0;

    while ((line = config_read_line(config))) {
        if (++iterations > 100000)
            break;

        switch (line->type) {
        case CONFIG_LINE_TYPE_SECTION:
            depth++;
            if (line->key)
                sink += strlen(line->key);
            if (line->value)
                sink += strlen(line->value);
            break;
        case CONFIG_LINE_TYPE_SECTION_END:
            /* Keep reading past an unmatched close: the parser emits
             * SECTION_END without checking a section is open, and we
             * want to see what the state machine does afterwards. */
            depth--;
            break;
        case CONFIG_LINE_TYPE_LINE:
            if (line->key)
                sink += strlen(line->key);
            if (line->value)
                sink += strlen(line->value);
            break;
        default:
            break;
        }
    }

    (void)depth;
    (void)sink;

    config_close(config);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    static char copy[32768];
    struct lwan_tpl *tpl;

    if (size > sizeof(copy) - 1)
        size = sizeof(copy) - 1;
    memcpy(copy, data, size);
    copy[size] = '\0';

    /* New route: the same bytes through the configuration-file parser
     * first, so on a fixed template build this is fully explored. */
    drive_config(reinterpret_cast<const uint8_t *>(copy), size);

    /* Anchor: same bytes-to-API mapping as the reference harness. */
    tpl = lwan_tpl_compile_string_full(copy, file_list_desc,
                                       LWAN_TPL_FLAG_CONST_TEMPLATE);
    if (tpl)
        lwan_tpl_free(tpl);

    return 0;
}