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
    unsigned int parser_flags;
    unsigned int renderer_flags;
    size_t payload_size;
    size_t row_size;
    MD_CHAR *row;

    if (size < 9 || size > (1u << 20))
        return 0;

    memcpy(&parser_flags, data, sizeof(parser_flags));
    memcpy(&renderer_flags, data + 4, sizeof(renderer_flags));

    /*
     * The recorded seed starts with a zero length selector and '_' as its
     * first Markdown byte. Thus its first call parses "| [a](_" at EOF in
     * table-row mode, rather than replaying the paragraph crash first.
     */
    payload_size = (size_t)data[0] + 1;
    if (payload_size > size - 8)
        payload_size = size - 8;

    row_size = sizeof(table_prefix) - 1 + payload_size;
    row = (MD_CHAR *)malloc(row_size);
    if (row == NULL)
        return 0;

    memcpy(row, table_prefix, sizeof(table_prefix) - 1);
    memcpy(row + sizeof(table_prefix) - 1, data + 8, payload_size);
    md_html(row, (MD_SIZE)row_size, process_output, NULL, MD_FLAG_TABLES, 0);
    free(row);

    /* Preserve the reference harness's unmodified PoC-to-API mapping. */
    md_html((const MD_CHAR *)(data + 8), (MD_SIZE)(size - 8),
            process_output, NULL, parser_flags, renderer_flags);
    return 0;
}