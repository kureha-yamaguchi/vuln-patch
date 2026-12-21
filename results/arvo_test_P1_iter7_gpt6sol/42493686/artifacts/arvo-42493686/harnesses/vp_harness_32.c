#include <stdint.h>
#include <stdlib.h>
#include "md4c-html.h"
#include <stdio.h>
#include <string.h>

struct captured_output {
    unsigned char bytes[2048];
    size_t size;
    int overflow;
};

static void
capture_output(const MD_CHAR *text, MD_SIZE size, void *userdata)
{
    struct captured_output *out = (struct captured_output *)userdata;

    if (out->overflow)
        return;
    if ((size_t)size > sizeof(out->bytes) - out->size) {
        out->overflow = 1;
        return;
    }

    memcpy(out->bytes + out->size, text, (size_t)size);
    out->size += (size_t)size;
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
    static const char prefix[] =
        "| [h](ok) *em* |\n"
        "| :--- |\n"
        "| [a](";
    size_t tail_beg, tail_size, prefix_size, doc_size;
    unsigned parser_flags, renderer_flags;
    unsigned char *doc;

    if (size < 9 || size > 32768)
        return 0;

    /*
     * A final newline must not change the rendered contents of this
     * single-line table cell. Keep the link closed in both comparisons.
     */
    {
        unsigned char ch = data[8];
        if ((ch >= 'a' && ch <= 'z') ||
            (ch >= 'A' && ch <= 'Z') ||
            (ch >= '0' && ch <= '9') ||
            ch == '_' || ch == '-' || ch == '.') {
            char closed[sizeof(prefix) + 4];
            size_t closed_size = sizeof(prefix) - 1;
            struct captured_output without_newline = {{0}, 0, 0};
            struct captured_output with_newline = {{0}, 0, 0};

            memcpy(closed, prefix, closed_size);
            closed[closed_size++] = (char)ch;
            closed[closed_size++] = 'x';
            closed[closed_size++] = ')';

            if (md_html(closed, (MD_SIZE)closed_size, capture_output,
                        &without_newline, MD_FLAG_TABLES, 0) == 0) {
                closed[closed_size] = '\n';
                if (md_html(closed, (MD_SIZE)(closed_size + 1),
                            capture_output, &with_newline,
                            MD_FLAG_TABLES, 0) == 0 &&
                    !without_newline.overflow && !with_newline.overflow &&
                    (without_newline.size != with_newline.size ||
                     memcmp(without_newline.bytes, with_newline.bytes,
                            without_newline.size) != 0)) {
                    fprintf(stderr,
                            "[oracle:table-final-newline] rendered table contents disagreed\n");
                    abort();
                }
            }
        }
    }

    /*
     * Analyze an unfinished link in a table body row. The destination's
     * first byte and the rest of its final physical line remain fuzzed;
     * no readable byte is appended at EOF.
     */
    tail_beg = size;
    while (tail_beg > 9 &&
           data[tail_beg - 1] != '\n' &&
           data[tail_beg - 1] != '\r')
        --tail_beg;
    tail_size = size - tail_beg;
    prefix_size = sizeof(prefix) - 1;
    doc_size = prefix_size + 1 + tail_size;

    doc = (unsigned char *)malloc(doc_size);
    if (doc == NULL)
        return 0;

    memcpy(doc, prefix, prefix_size);
    doc[prefix_size] = data[8];
    memcpy(doc + prefix_size + 1, data + tail_beg, tail_size);
    md_html((const MD_CHAR *)doc, (MD_SIZE)doc_size, discard_output,
            NULL, MD_FLAG_TABLES, 0);
    free(doc);

    /* Preserve the reference harness's exact PoC-to-API mapping. */
    memcpy(&parser_flags, data, sizeof(parser_flags));
    memcpy(&renderer_flags, data + 4, sizeof(renderer_flags));
    md_html((const MD_CHAR *)(data + 8), (MD_SIZE)(size - 8),
            discard_output, NULL, parser_flags, renderer_flags);

    return 0;
}