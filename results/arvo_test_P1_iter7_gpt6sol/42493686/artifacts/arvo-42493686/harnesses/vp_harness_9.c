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
    const uint8_t *body;
    size_t body_size;
    char *out;

    if (size < 8)
        return 0;

    memcpy(&parser_flags, data, sizeof(parser_flags));
    memcpy(&renderer_flags, data + 4, sizeof(renderer_flags));
    body = data + 8;
    body_size = size - 8;

    if (body_size > (size_t)-1 / 3)
        return 0;
    out = malloc(body_size * 3);
    if (out == NULL && body_size != 0)
        return 0;

    /* Exercise the BOM-rebased input before replaying the original mapping. */
    if (sizeof(MD_CHAR) == 1 && body_size != 0) {
        static const unsigned char prefix[] = {
            0xef, 0xbb, 0xbf, '[', 'a', ']', '('
        };
        size_t dest_size = 1;

        if (body_size >= 3)
            dest_size += body[2];
        if (dest_size > body_size)
            dest_size = body_size;

        {
            unsigned char *candidate = malloc(sizeof(prefix) + dest_size);
            if (candidate != NULL) {
                memcpy(candidate, prefix, sizeof(prefix));
                memcpy(candidate + sizeof(prefix), body, dest_size);

                md_html((const MD_CHAR *)candidate,
                        (MD_SIZE)(sizeof(prefix) + dest_size),
                        process_output, out, parser_flags,
                        MD_HTML_FLAG_SKIP_UTF8_BOM);
                free(candidate);
            }
        }
    }

    md_html((const MD_CHAR *)body, (MD_SIZE)body_size,
            process_output, out, parser_flags, renderer_flags);
    free(out);
    return 0;
}