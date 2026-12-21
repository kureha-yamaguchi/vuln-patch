#include <stdint.h>
#include <stdlib.h>
#include "md4c-html.h"
#include <stdio.h>
#include <string.h>

struct output_digest {
    uint64_t hash;
    uint64_t length;
};

static void
process_output(const MD_CHAR *text, MD_SIZE size, void *userdata)
{
    struct output_digest *digest = (struct output_digest *)userdata;
    const unsigned char *bytes = (const unsigned char *)text;
    size_t n = (size_t)size * sizeof(MD_CHAR);
    size_t i;

    digest->length += n;
    for (i = 0; i < n; i++) {
        digest->hash ^= bytes[i];
        digest->hash *= UINT64_C(1099511628211);
    }
}

static void
discard_output(const MD_CHAR *text, MD_SIZE size, void *userdata)
{
    (void)text;
    (void)size;
    (void)userdata;
}

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    static const unsigned char prefix[] = {
        0xef, 0xbb, 0xbf, '[', 'a', ']', '('
    };
    unsigned int parser_flags, renderer_flags;
    size_t payload_size, bom_size, plain_size;
    unsigned char *bom_input, *plain_input;
    struct output_digest bom_output = {
        UINT64_C(14695981039346656037), 0
    };
    struct output_digest plain_output = {
        UINT64_C(14695981039346656037), 0
    };
    int bom_result, plain_result;

    if (size < 8)
        return 0;

    memcpy(&parser_flags, data, 4);
    memcpy(&renderer_flags, data + 4, 4);
    payload_size = size - 8;

    if (sizeof(MD_CHAR) == 1 && payload_size <= SIZE_MAX - sizeof(prefix)) {
        bom_size = sizeof(prefix) + payload_size;
        plain_size = bom_size - 3;
        bom_input = (unsigned char *)malloc(bom_size);
        plain_input = (unsigned char *)malloc(plain_size);

        if (bom_input != NULL && plain_input != NULL) {
            memcpy(bom_input, prefix, sizeof(prefix));
            memcpy(bom_input + sizeof(prefix), data + 8, payload_size);
            memcpy(plain_input, bom_input + 3, plain_size);

            /* The BOM branch must render exactly the same Markdown as its
             * separately allocated, unprefixed counterpart. Neither input
             * has a sentinel or a harness-supplied closing parenthesis. */
            bom_result = md_html((const MD_CHAR *)bom_input,
                                 (MD_SIZE)bom_size, process_output,
                                 &bom_output, parser_flags,
                                 MD_HTML_FLAG_SKIP_UTF8_BOM);
            plain_result = md_html((const MD_CHAR *)plain_input,
                                   (MD_SIZE)plain_size, process_output,
                                   &plain_output, parser_flags, 0);

            if (bom_result == 0 && plain_result == 0 &&
                (bom_output.length != plain_output.length ||
                 bom_output.hash != plain_output.hash)) {
                fprintf(stderr,
                        "[oracle:bom-equivalence] BOM-skipped rendering "
                        "disagreed with unprefixed rendering\n");
                abort();
            }
        }

        free(plain_input);
        free(bom_input);
    }

    /* Preserve the reference target's PoC bytes-to-API mapping. */
    md_html((const MD_CHAR *)(data + 8), (MD_SIZE)payload_size,
            discard_output, NULL, parser_flags, renderer_flags);
    return 0;
}