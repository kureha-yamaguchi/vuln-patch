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
    static const char scaffold[] =
        "[x](d \"first\nsecond\")\n\n"
        "| h |\n"
        "| --- |\n"
        "| [a](";
    unsigned parser_flags;
    unsigned renderer_flags;
    size_t document_size;
    char *document;
    char *out;

    if (size < 9 || size > (1u << 20))
        return 0;

    memcpy(&parser_flags, data, sizeof(parser_flags));
    memcpy(&renderer_flags, data + 4, sizeof(renderer_flags));

    /*
     * Resolve a valid multiline title first, then analyze an unfinished
     * link in the final table row. Allocate exactly the supplied document
     * length: the byte after the row's destination is not part of the input.
     */
    document_size = sizeof(scaffold) - 1 + 1;
    document = (char *)malloc(document_size);
    if (document == NULL)
        return 0;

    memcpy(document, scaffold, sizeof(scaffold) - 1);
    document[sizeof(scaffold) - 1] = (char)data[8];

    md_html((const MD_CHAR *)document, (MD_SIZE)document_size,
            process_output, NULL, MD_FLAG_TABLES, 0);
    free(document);

    /* Preserve the reference harness's exact PoC-to-API mapping. */
    out = (char *)malloc((size - 8) * 3);
    if (out == NULL)
        return 0;

    md_html((const MD_CHAR *)(data + 8), (MD_SIZE)(size - 8),
            process_output, out, parser_flags, renderer_flags);
    free(out);
    return 0;
}