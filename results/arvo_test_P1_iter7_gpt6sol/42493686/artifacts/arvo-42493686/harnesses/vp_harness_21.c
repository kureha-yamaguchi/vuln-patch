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
    static const char before_destination[] = "[a](x";
    static const char before_payload[] =
        " \"first\nsecond\")\n\n"
        "| h |\n"
        "| --- |\n"
        "| [a](";
    unsigned int parser_flags;
    unsigned int renderer_flags;
    size_t payload_size;
    size_t constructed_size;
    char *constructed;
    char *out;
    size_t off = 0;

    if(size < 8 || size > 1024 * 1024)
        return 0;

    memcpy(&parser_flags, data, sizeof(parser_flags));
    memcpy(&renderer_flags, data + 4, sizeof(renderer_flags));
    payload_size = size - 8;

    constructed_size = (sizeof(before_destination) - 1) + 1 +
                       (sizeof(before_payload) - 1) + payload_size;
    constructed = malloc(constructed_size);
    out = malloc(payload_size * 3 + 1);
    if(constructed == NULL || out == NULL) {
        free(constructed);
        free(out);
        return 0;
    }

    memcpy(constructed + off, before_destination,
           sizeof(before_destination) - 1);
    off += sizeof(before_destination) - 1;

    /* Leave the destination byte unrestricted; the recorded seed supplies '_'. */
    constructed[off++] = (char)data[8];

    memcpy(constructed + off, before_payload, sizeof(before_payload) - 1);
    off += sizeof(before_payload) - 1;
    memcpy(constructed + off, data + 8, payload_size);

    /* Exercise multiline-title handling before the table's final body row. */
    md_html((const MD_CHAR *)constructed, (MD_SIZE)constructed_size,
            process_output, out, MD_FLAG_TABLES, 0);
    free(constructed);

    /* Preserve the reference harness's exact PoC-to-API mapping. */
    md_html((const MD_CHAR *)(data + 8), (MD_SIZE)payload_size,
            process_output, out, parser_flags, renderer_flags);
    free(out);
    return 0;
}