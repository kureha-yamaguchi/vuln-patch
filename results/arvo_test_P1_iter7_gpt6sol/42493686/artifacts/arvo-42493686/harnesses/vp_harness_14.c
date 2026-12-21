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
    unsigned int parser_flags;
    unsigned int renderer_flags;
    MD_CHAR image[sizeof("![alt](")]; /* Prefix, plus one destination byte. */
    char output_dummy;

    if (size < 9)
        return 0;

    memcpy(&parser_flags, data, sizeof(parser_flags));
    memcpy(&renderer_flags, data + 4, sizeof(renderer_flags));

    /*
     * Exercise the image-link path first. The destination is the unmodified
     * last fuzz byte, with its full byte range available to the fuzzer.
     * Allocate exactly the supplied length: there is no readable terminator
     * after a candidate that reaches EOF.
     */
    memcpy(image, "![alt](", sizeof(image) - 1);
    image[sizeof(image) - 1] = (MD_CHAR)data[size - 1];
    md_html(image, (MD_SIZE)sizeof(image), process_output, &output_dummy, 0, 0);

    /* Preserve the reference harness's PoC-to-API mapping. */
    md_html((const MD_CHAR *)(data + 8), (MD_SIZE)(size - 8),
            process_output, &output_dummy, parser_flags, renderer_flags);

    return 0;
}