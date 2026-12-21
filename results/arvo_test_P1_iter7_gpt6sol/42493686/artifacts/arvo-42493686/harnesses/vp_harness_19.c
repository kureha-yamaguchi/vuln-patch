#include <stdint.h>
#include <stdlib.h>
#include "md4c-html.h"
#include <stdio.h>
#include <string.h>

typedef struct {
    uint64_t hash;
    uint64_t bytes;
} OutputDigest;

static void
process_output(const MD_CHAR *text, MD_SIZE size, void *userdata)
{
    OutputDigest *digest = (OutputDigest *)userdata;
    const unsigned char *bytes = (const unsigned char *)text;
    size_t n = (size_t)size * sizeof(*text);
    size_t i;

    if (digest == NULL)
        return;

    for (i = 0; i < n; i++) {
        digest->hash ^= bytes[i];
        digest->hash *= UINT64_C(1099511628211);
    }
    digest->bytes += n;
}

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    static const char table_prefix[] = "| h |\n| --- |\n| [a](x";
    const uint8_t *payload;
    size_t payload_size, tail_start, tail_size, prefix_size, doc_size;
    unsigned int parser_flags, renderer_flags;
    unsigned char *with_close, *with_newline, *exact;
    OutputDigest close_output = { UINT64_C(14695981039346656037), 0 };
    OutputDigest newline_output = { UINT64_C(14695981039346656037), 0 };
    int close_result, newline_result;

    if (size < 8 || size > (1u << 20))
        return 0;

    /* Preserve the reference harness's two flag words and raw-byte input. */
    memcpy(&parser_flags, data, 4);
    memcpy(&renderer_flags, data + 4, 4);
    payload = data + 8;
    payload_size = size - 8;

    /* Use the final physical line verbatim so the constructed body row ends
       at the supplied buffer boundary, even when the seed has earlier lines. */
    tail_start = payload_size;
    while (tail_start > 0 &&
           payload[tail_start - 1] != '\n' &&
           payload[tail_start - 1] != '\r')
        tail_start--;
    tail_size = payload_size - tail_start;

    prefix_size = sizeof(table_prefix) - 1;
    doc_size = prefix_size + tail_size;

    with_close = (unsigned char *)malloc(doc_size + 32);
    with_newline = (unsigned char *)malloc(doc_size + 32);
    exact = (unsigned char *)malloc(doc_size);
    if (with_close == NULL || with_newline == NULL || exact == NULL) {
        free(with_close);
        free(with_newline);
        free(exact);
        return 0;
    }

    memcpy(with_close, table_prefix, prefix_size);
    memcpy(with_close + prefix_size, payload + tail_start, tail_size);
    memcpy(with_newline, with_close, doc_size);
    memcpy(exact, with_close, doc_size);

    /* Both calls declare the same input size. A correct length-based parser
       must produce the same output regardless of bytes beyond that size. */
    memset(with_close + doc_size, 0, 32);
    memset(with_newline + doc_size, 0, 32);
    with_close[doc_size] = ')';
    with_newline[doc_size] = '\n';

    close_result = md_html((const MD_CHAR *)with_close, (MD_SIZE)doc_size,
                           process_output, &close_output, MD_FLAG_TABLES, 0);
    newline_result = md_html((const MD_CHAR *)with_newline, (MD_SIZE)doc_size,
                             process_output, &newline_output, MD_FLAG_TABLES, 0);

    if (close_result == 0 && newline_result == 0 &&
        (close_output.bytes != newline_output.bytes ||
         close_output.hash != newline_output.hash)) {
        fprintf(stderr, "[oracle:table-eof] bytes beyond input_size changed HTML output\n");
        abort();
    }

    /* Give ASan an exact allocation for the table-row path as well. */
    md_html((const MD_CHAR *)exact, (MD_SIZE)doc_size,
            process_output, NULL, MD_FLAG_TABLES, 0);

    free(with_close);
    free(with_newline);
    free(exact);

    /* Keep the recorded PoC's original bytes-to-API mapping as the anchor. */
    md_html((const MD_CHAR *)payload, (MD_SIZE)payload_size,
            process_output, NULL, parser_flags, renderer_flags);
    return 0;
}