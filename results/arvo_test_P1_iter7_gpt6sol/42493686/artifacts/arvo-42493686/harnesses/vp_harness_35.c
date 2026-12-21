#include <stdint.h>
#include <stdlib.h>
#include "md4c-html.h"

#include <stddef.h>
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
    static const char prefix[] = "[m](d \"first\nsecond";
    static const char scaffold[] =
        "last\")\n\n"
        "| h |\n"
        "| --- |\n"
        "| [a](";
    const uint8_t *payload;
    size_t payload_size, row_size, doc_size, pos;
    char *doc;
    unsigned parser_flags, renderer_flags;

    if(size < 9)
        return 0;

    memcpy(&parser_flags, data, sizeof(parser_flags));
    memcpy(&renderer_flags, data + 4, sizeof(renderer_flags));
    payload = data + 8;
    payload_size = size - 8;

    /* Keep the unfinished link in one final table row, even when the
     * recorded input contains subsequent Markdown lines. */
    row_size = 0;
    while(row_size < payload_size &&
          payload[row_size] != '\n' && payload[row_size] != '\r')
        row_size++;

    if(row_size > SIZE_MAX - (sizeof(prefix) - 1) - 1 -
                         (sizeof(scaffold) - 1))
        return 0;
    doc_size = (sizeof(prefix) - 1) + 1 +
               (sizeof(scaffold) - 1) + row_size;
    doc = (char *)malloc(doc_size);
    if(doc == NULL)
        return 0;

    pos = 0;
    memcpy(doc + pos, prefix, sizeof(prefix) - 1);
    pos += sizeof(prefix) - 1;
    doc[pos++] = (char)payload[0];
    memcpy(doc + pos, scaffold, sizeof(scaffold) - 1);
    pos += sizeof(scaffold) - 1;
    memcpy(doc + pos, payload, row_size);

    /* The multiline title exercises link-title merging before table-row
     * inline analysis sees the fuzz-controlled, unterminated destination. */
    md_html((const MD_CHAR *)doc, (MD_SIZE)doc_size,
            process_output, NULL, MD_FLAG_TABLES, 0);
    free(doc);

    /* Preserve the reference harness's exact PoC-to-API mapping. */
    md_html((const MD_CHAR *)payload, (MD_SIZE)payload_size,
            process_output, NULL, parser_flags, renderer_flags);
    return 0;
}