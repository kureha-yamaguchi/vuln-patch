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

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    static const char prefix[] =
        "[a](b \"first\nsecond\")\n\n"
        "| h |\n"
        "| --- |\n"
        "| [a](";
    const size_t prefix_size = sizeof(prefix) - 1;
    unsigned int parser_flags, renderer_flags;
    size_t body_size, table_size;
    MD_CHAR *table_input;

    if (size < 8 || sizeof(parser_flags) != 4)
        return 0;

    /* Preserve the reference harness's flags and raw input mapping. */
    memcpy(&parser_flags, data, 4);
    memcpy(&renderer_flags, data + 4, 4);
    body_size = size - 8;

    if (body_size > SIZE_MAX - prefix_size)
        return 0;
    table_size = prefix_size + body_size;
    if ((size_t)(MD_SIZE)table_size != table_size ||
        (size_t)(MD_SIZE)body_size != body_size)
        return 0;

    table_input = malloc(table_size);
    if (table_input == NULL)
        return 0;

    /*
     * Process a multiline link title before the table. Its successful
     * resolution exercises the multiline-title merge path. The fuzz bytes
     * then form the remainder of the final table-row link, ending at EOF.
     */
    memcpy(table_input, prefix, prefix_size);
    if (body_size != 0)
        memcpy((char *)table_input + prefix_size, data + 8, body_size);
    md_html(table_input, (MD_SIZE)table_size, process_output, NULL,
            MD_FLAG_TABLES, 0);
    free(table_input);

    /* Retain the recorded PoC's original bytes-to-API mapping. */
    md_html((const MD_CHAR *)(data + 8), (MD_SIZE)body_size,
            process_output, NULL, parser_flags, renderer_flags);
    return 0;
}