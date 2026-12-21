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
    static const char scaffold[] = "| h |\n| --- |\n| [a](";
    const size_t prefix_len = sizeof(scaffold) - 1;
    const uint8_t *payload;
    size_t payload_len, end, beg, cell_len, i;
    MD_CHAR *markdown;

    if (size < 8 || size > 65536)
        return 0;

    /* Preserve the reference harness's eight-byte flags/body split. */
    payload = data + 8;
    payload_len = size - 8;

    /* Keep arbitrary cell bytes, but not a second Markdown line: that would
       exercise block-container recognition rather than the EOF link path. */
    end = payload_len;
    while (end > 0 && (payload[end - 1] == '\n' || payload[end - 1] == '\r'))
        --end;
    beg = end;
    while (beg > 0 && payload[beg - 1] != '\n' && payload[beg - 1] != '\r')
        --beg;
    cell_len = end - beg;

    markdown = malloc(prefix_len + (cell_len ? cell_len : 1));
    if (markdown == NULL)
        return 0;
    memcpy(markdown, scaffold, prefix_len);
    if (cell_len != 0)
        memcpy(markdown + prefix_len, payload + beg, cell_len);

    /* The body row ends inside its last cell, with no supplied closing ')'. */
    md_html(markdown, (MD_SIZE)(prefix_len + cell_len),
            process_output, NULL, MD_FLAG_TABLES, 0);

    /* A single unmodified fuzz byte gives the EOF candidate a simple
       destination even when the PoC's final line contains other syntax. */
    for (i = 0; i < payload_len; ++i) {
        uint8_t ch = payload[i];
        if ((ch >= 'a' && ch <= 'z') ||
            (ch >= 'A' && ch <= 'Z') ||
            (ch >= '0' && ch <= '9')) {
            markdown[prefix_len] = (MD_CHAR)ch;
            md_html(markdown, (MD_SIZE)(prefix_len + 1),
                    process_output, NULL, MD_FLAG_TABLES, 0);
            break;
        }
    }
    free(markdown);

    /* Retain the exact reference bytes-to-API mapping only for a single,
       non-container-looking line; arbitrary multiline PoCs belong to the
       table-cell calls above, not block-container fuzzing. */
    if (payload_len != 0 &&
        ((payload[0] >= 'a' && payload[0] <= 'z') ||
         (payload[0] >= 'A' && payload[0] <= 'Z'))) {
        for (i = 0; i < payload_len; ++i) {
            if (payload[i] == '\n' || payload[i] == '\r')
                return 0;
        }

        {
            unsigned parser_flags, renderer_flags;
            memcpy(&parser_flags, data, sizeof(parser_flags));
            memcpy(&renderer_flags, data + 4, sizeof(renderer_flags));
            md_html(payload, (MD_SIZE)payload_len, process_output, NULL,
                    parser_flags, renderer_flags);
        }
    }

    return 0;
}