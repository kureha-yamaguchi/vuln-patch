#include <stdint.h>
#include <stdlib.h>
#include "md4c-html.h"

#include <stdio.h>
#include <string.h>

typedef struct {
    char *bytes;
    size_t size;
    size_t capacity;
    int failed;
} Output;

static void
process_output(const MD_CHAR *text, MD_SIZE size, void *userdata)
{
    Output *out = (Output *)userdata;
    size_t n = (size_t)size;
    char *p;
    size_t capacity;

    if (out == NULL || out->failed)
        return;

    if (n > (1U << 20) - out->size) {
        out->failed = 1;
        return;
    }
    if (n == 0)
        return;

    if (out->size + n > out->capacity) {
        capacity = out->capacity ? out->capacity : 256;
        while (capacity < out->size + n)
            capacity *= 2;
        p = (char *)realloc(out->bytes, capacity);
        if (p == NULL) {
            out->failed = 1;
            return;
        }
        out->bytes = p;
        out->capacity = capacity;
    }

    memcpy(out->bytes + out->size, text, n);
    out->size += n;
}

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    static const char prefix[] =
        "[probe](dest \"first\nsecond\")\n\n"
        "| h |\n"
        "| --- |\n"
        "| [a](";
    unsigned parser_flags, renderer_flags;
    const uint8_t *payload;
    size_t payload_size, tail_start = 0, i, tail_size, doc_size;
    char *doc;
    int compare_newline = 1;
    int first_result;
    Output first = {0}, second = {0};

    if (size < 8 || size > 65536)
        return 0;

    memcpy(&parser_flags, data, sizeof(parser_flags));
    memcpy(&renderer_flags, data + 4, sizeof(renderer_flags));
    payload = data + 8;
    payload_size = size - 8;

    /* Keep the last fuzz-controlled line as the final table row's
       destination, with no added byte after it in the first parse. */
    for (i = 0; i < payload_size; i++) {
        if (payload[i] == '\n' || payload[i] == '\r')
            tail_start = i + 1;
    }
    tail_size = payload_size - tail_start;
    doc_size = sizeof(prefix) - 1 + tail_size;
    doc = (char *)malloc(doc_size + 1);
    if (doc == NULL)
        return 0;

    memcpy(doc, prefix, sizeof(prefix) - 1);
    memcpy(doc + sizeof(prefix) - 1, payload + tail_start, tail_size);

    /* An ASCII-alphanumeric unfinished destination has identical Markdown
       meaning whether or not the document ends with one newline. */
    for (i = 0; i < tail_size; i++) {
        unsigned char ch = payload[tail_start + i];
        if (!((ch >= 'a' && ch <= 'z') ||
              (ch >= 'A' && ch <= 'Z') ||
              (ch >= '0' && ch <= '9'))) {
            compare_newline = 0;
            break;
        }
    }

    first_result = md_html((const MD_CHAR *)doc, (MD_SIZE)doc_size,
                           process_output, compare_newline ? &first : NULL,
                           MD_FLAG_TABLES, 0);

    if (compare_newline && first_result == 0 && !first.failed) {
        int second_result;
        doc[doc_size] = '\n';
        second_result = md_html((const MD_CHAR *)doc, (MD_SIZE)(doc_size + 1),
                                process_output, &second, MD_FLAG_TABLES, 0);
        if (second_result == 0 && !second.failed &&
            (first.size != second.size ||
             memcmp(first.bytes, second.bytes, first.size) != 0)) {
            fprintf(stderr,
                    "[oracle:table-row-final-newline] equivalent table rows rendered differently\n");
            abort();
        }
    }

    free(first.bytes);
    free(second.bytes);
    free(doc);

    /* Preserve the reference harness's exact PoC-to-API mapping. */
    md_html((const MD_CHAR *)(data + 8), (MD_SIZE)(size - 8),
            process_output, NULL, parser_flags, renderer_flags);
    return 0;
}