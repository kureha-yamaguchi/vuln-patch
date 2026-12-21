#include <stdint.h>
#include <stdlib.h>
#include "md4c-html.h"

#include <string.h>

static void
process_output(const MD_CHAR* text, MD_SIZE size, void* userdata)
{
    (void)text;
    (void)size;
    (void)userdata;
}

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    unsigned int parser_flags;
    unsigned int renderer_flags;
    const uint8_t *payload;
    size_t payload_size;
    MD_CHAR short_heading[7] = { '#', ' ', '[', 'a', ']', '(', 0 };
    MD_CHAR *full_heading;

    if(size < 9 || size > SIZE_MAX - 6)
        return 0;

    memcpy(&parser_flags, data, 4);
    memcpy(&renderer_flags, data + 4, 4);
    payload = data + 8;
    payload_size = size - 8;

    /* Keep an unfinished link in an ATX heading even when the seed contains
     * newlines. The destination byte is unrestricted and ends at EOF. */
    short_heading[6] = (MD_CHAR)payload[0];
    md_html(short_heading, 7, process_output, NULL, 0, 0);

    /* Also expose the entire fuzz-controlled destination to heading parsing. */
    full_heading = malloc(6 + payload_size);
    if(full_heading != NULL) {
        memcpy(full_heading, "# [a](", 6);
        memcpy(full_heading + 6, payload, payload_size);
        md_html(full_heading, 6 + payload_size, process_output, NULL, 0, 0);
        free(full_heading);
    }

    /* Preserve the reference harness's exact raw-input mapping for the PoC. */
    md_html((const MD_CHAR *)payload, payload_size, process_output, NULL,
            parser_flags, renderer_flags);
    return 0;
}