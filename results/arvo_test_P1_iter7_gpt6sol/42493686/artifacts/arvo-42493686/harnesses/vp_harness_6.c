#include <stdint.h>
#include <stdlib.h>
#include "md4c-html.h"

#include <string.h>

static void
process_output(const MD_CHAR *text, MD_SIZE size, void *userdata)
{
    (void)text;
    (void)size;
    (void)userdata;
}

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    static const char table_prefix[] = "| h |\n| --- |\n| [a](";
    unsigned int parser_flags, renderer_flags;

    if(size < 8)
        return 0;

    memcpy(&parser_flags, data, 4);
    memcpy(&renderer_flags, data + 4, 4);

    if(size >= 11) {
        size_t field_size = data[10];
        size_t available = size - 11;
        size_t prefix_size = sizeof(table_prefix) - 1;
        char *table;

        if(field_size > available)
            field_size = available;
        if(field_size > SIZE_MAX - prefix_size)
            return 0;

        table = malloc(prefix_size + field_size);
        if(table != NULL) {
            memcpy(table, table_prefix, prefix_size);
            memcpy(table + prefix_size, data + 11, field_size);

            /* The body cell, not a trailing delimiter, ends at input_size. */
            md_html(table, prefix_size + field_size, process_output, NULL,
                    MD_FLAG_TABLES, 0);
            free(table);
        }
    }

    /* Preserve the reference target's mapping for the recorded PoC. */
    md_html((const MD_CHAR *)(data + 8), size - 8, process_output, NULL,
            parser_flags, renderer_flags);
    return 0;
}