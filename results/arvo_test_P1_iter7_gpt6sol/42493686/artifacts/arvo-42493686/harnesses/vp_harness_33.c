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
    static const char prefix[] = "[x](u \"first";
    static const char middle[] =
        "\nsecond\")\n\n"
        "| h |\n"
        "| --- |\n"
        "| [a](";
    unsigned int parser_flags, renderer_flags;
    size_t tail_start, tail_size, doc_size, off;
    char *doc;

    if (size < 9 || size > (1u << 20))
        return 0;

    /* Preserve the reference target's eight-byte flags and raw-input mapping. */
    memcpy(&parser_flags, data, 4);
    memcpy(&renderer_flags, data + 4, 4);

    /* Put an unmodified, newline-free suffix at the final table-row EOF. */
    tail_start = size;
    while (tail_start > 8 &&
           data[tail_start - 1] != '\n' &&
           data[tail_start - 1] != '\r')
        tail_start--;
    tail_size = size - tail_start;

    doc_size = (sizeof(prefix) - 1) + 1 +
               (sizeof(middle) - 1) + tail_size;
    doc = (char *)malloc(doc_size);
    if (doc == NULL)
        return 0;

    off = 0;
    memcpy(doc + off, prefix, sizeof(prefix) - 1);
    off += sizeof(prefix) - 1;
    doc[off++] = (char)data[8];
    memcpy(doc + off, middle, sizeof(middle) - 1);
    off += sizeof(middle) - 1;
    memcpy(doc + off, data + tail_start, tail_size);

    /* The fuzz-controlled multiline title is processed before the table row. */
    md_html((const MD_CHAR *)doc, (MD_SIZE)doc_size,
            process_output, NULL, MD_FLAG_TABLES, 0);
    free(doc);

    /* Also retain the recorded PoC's exact bytes-to-API mapping. */
    md_html((const MD_CHAR *)(data + 8), (MD_SIZE)(size - 8),
            process_output, NULL, parser_flags, renderer_flags);
    return 0;
}