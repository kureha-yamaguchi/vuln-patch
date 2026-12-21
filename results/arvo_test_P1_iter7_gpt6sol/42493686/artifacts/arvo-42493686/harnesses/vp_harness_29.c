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
    static const char table_prefix[] =
        "| [**head**](dest) |\n"
        "| :---: |\n"
        "| [**cell**](dest \"title\") |\n"
        "| [a](";
    unsigned int parser_flags;
    unsigned int renderer_flags;
    const uint8_t *payload;
    size_t payload_size;
    size_t tail_start = 0;
    size_t prefix_size = sizeof(table_prefix) - 1;
    size_t tail_size;
    char *table;
    size_t i;

    if (size < 8)
        return 0;

    memcpy(&parser_flags, data, sizeof(parser_flags));
    memcpy(&renderer_flags, data + 4, sizeof(renderer_flags));
    payload = data + 8;
    payload_size = size - 8;

    /* Keep the final candidate in one table row, including when the seed
       contains earlier newlines. Its destination remains fuzzer-controlled. */
    for (i = 0; i < payload_size; i++) {
        if (payload[i] == '\n' || payload[i] == '\r')
            tail_start = i + 1;
    }
    tail_size = payload_size - tail_start;

    if (tail_size <= SIZE_MAX - sizeof(table_prefix)) {
        table = (char *)malloc(prefix_size + tail_size + 1);
        if (table != NULL) {
            memcpy(table, table_prefix, prefix_size);
            memcpy(table + prefix_size, payload + tail_start, tail_size);
            table[prefix_size + tail_size] = '\0';

            /* Process completed links in earlier table cells before analyzing
               the unfinished link in the final body row. */
            md_html((const MD_CHAR *)table, (MD_SIZE)(prefix_size + tail_size),
                    process_output, NULL, MD_FLAG_TABLES, 0);
            free(table);
        }
    }

    /* Preserve the reference harness's exact bytes-to-API mapping as the
       anchored call, after exercising the table-row route. */
    md_html((const MD_CHAR *)payload, (MD_SIZE)payload_size,
            process_output, NULL, parser_flags, renderer_flags);

    return 0;
}