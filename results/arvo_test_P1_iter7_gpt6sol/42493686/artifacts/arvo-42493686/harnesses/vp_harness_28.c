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
    static const char title_start[] = "[x](dest \"first";
    static const char title_end[] =
        "\nsecond\")\n\n| h |\n| --- |\n| [a](";
    static const char table_start[] = "| h |\n| --- |\n| [a](";
    const uint8_t *payload;
    size_t payload_size, pos;
    unsigned int parser_flags = 0, renderer_flags = 0;
    char *doc;

    if(size <= 8 || size > (1u << 20))
        return 0;

    memcpy(&parser_flags, data, 4);
    memcpy(&renderer_flags, data + 4, 4);
    payload = data + 8;
    payload_size = size - 8;

    doc = malloc(payload_size + sizeof(title_start) +
                 sizeof(title_end) + 2);
    if(doc == NULL)
        return 0;

    /*
     * Exercise multiline title handling before the anchored call. Its first
     * title byte and the table-row link candidate both come from the input.
     * A final newline keeps this preliminary parse from testing past EOF.
     */
    pos = 0;
    memcpy(doc + pos, title_start, sizeof(title_start) - 1);
    pos += sizeof(title_start) - 1;
    doc[pos++] = (char)payload[0];
    memcpy(doc + pos, title_end, sizeof(title_end) - 1);
    pos += sizeof(title_end) - 1;
    memcpy(doc + pos, payload, payload_size);
    pos += payload_size;
    doc[pos++] = '\n';
    md_html((const MD_CHAR *)doc, (MD_SIZE)pos, process_output, NULL,
            MD_FLAG_TABLES, 0);

    /* Preserve the reference harness's exact payload, length and flags. */
    md_html((const MD_CHAR *)payload, (MD_SIZE)payload_size,
            process_output, NULL, parser_flags, renderer_flags);

    /* On builds where the anchored crash is fixed, test a table row at EOF. */
    pos = sizeof(table_start) - 1;
    memcpy(doc, table_start, pos);
    memcpy(doc + pos, payload, payload_size);
    pos += payload_size;
    md_html((const MD_CHAR *)doc, (MD_SIZE)pos, process_output, NULL,
            MD_FLAG_TABLES, 0);

    free(doc);
    return 0;
}