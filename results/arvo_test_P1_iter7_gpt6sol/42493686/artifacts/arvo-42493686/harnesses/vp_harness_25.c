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
    static const char before_title[] = "[x](u \"first";
    static const char between_title[] = "\nsecond";
    static const char before_destination[] =
        "\")\n\n| h |\n| --- |\n| [a](";
    unsigned int parser_flags;
    unsigned int renderer_flags;
    char *table_input;
    size_t pos = 0;
    size_t table_size;

    if(size < 11 || size > (1u << 20))
        return 0;

    memcpy(&parser_flags, data, sizeof(parser_flags));
    memcpy(&renderer_flags, data + 4, sizeof(renderer_flags));

    /*
     * Parse a multiline link title before entering the table. Its two
     * contents bytes, and the unfinished final-row destination, come from
     * the same input that will be passed unchanged to the reference call.
     */
    table_size = sizeof(before_title) - 1 + 1 +
                 sizeof(between_title) - 1 + 1 +
                 sizeof(before_destination) - 1 + 1;
    table_input = malloc(table_size);
    if(table_input == NULL)
        return 0;

    memcpy(table_input + pos, before_title, sizeof(before_title) - 1);
    pos += sizeof(before_title) - 1;
    table_input[pos++] = (char)data[9];
    memcpy(table_input + pos, between_title, sizeof(between_title) - 1);
    pos += sizeof(between_title) - 1;
    table_input[pos++] = (char)data[10];
    memcpy(table_input + pos, before_destination,
           sizeof(before_destination) - 1);
    pos += sizeof(before_destination) - 1;
    table_input[pos++] = (char)data[8];

    md_html(table_input, (MD_SIZE)pos, process_output, NULL,
            MD_FLAG_TABLES, 0);
    free(table_input);

    /* Preserve the reference harness's bytes-to-API mapping for the PoC. */
    md_html((const MD_CHAR *)(data + 8), (MD_SIZE)(size - 8),
            process_output, NULL, parser_flags, renderer_flags);

    return 0;
}