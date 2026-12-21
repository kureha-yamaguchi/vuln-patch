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
        "![alt](x \"first\nsecond\")\n"
        "[[target|label]]\n"
        "![alt](";
    const size_t prefix_size = sizeof(prefix) - 1;
    unsigned int parser_flags;
    unsigned int renderer_flags;
    size_t payload_size;
    char *variant;
    char *out;

    if (size < 8)
        return 0;

    /* Preserve the reference harness's flags and unchanged payload mapping. */
    memcpy(&parser_flags, data, 4);
    memcpy(&renderer_flags, data + 4, 4);
    data += 8;
    payload_size = size - 8;

    if (payload_size > SIZE_MAX - prefix_size ||
        payload_size > SIZE_MAX / 3)
        return 0;

    variant = malloc(prefix_size + payload_size);
    out = malloc(payload_size * 3);
    if (variant == NULL || (payload_size != 0 && out == NULL)) {
        free(variant);
        free(out);
        return 0;
    }

    /*
     * Exercise multiline image-title handling and wiki-link resolution
     * before resolving an image whose destination extends to the exact EOF.
     * The destination is copied verbatim; no closing ')' is appended.
     */
    memcpy(variant, prefix, prefix_size);
    memcpy(variant + prefix_size, data, payload_size);
    md_html((const MD_CHAR *)variant, prefix_size + payload_size,
            process_output, out, MD_FLAG_WIKILINKS, 0);
    free(variant);

    /* Recorded-PoC anchor: the same data, length, flags and API call. */
    md_html((const MD_CHAR *)data, payload_size, process_output, out,
            parser_flags, renderer_flags);
    free(out);
    return 0;
}