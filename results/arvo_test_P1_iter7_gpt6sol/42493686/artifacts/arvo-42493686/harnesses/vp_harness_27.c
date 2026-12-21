#include <stdint.h>
#include <stdlib.h>
#include "md4c-html.h"

#include <stdio.h>
#include <string.h>

typedef struct {
    unsigned char *bytes;
    size_t length;
    size_t capacity;
    int failed;
} HTML_OUTPUT;

static void
capture_output(const MD_CHAR *text, MD_SIZE size, void *userdata)
{
    HTML_OUTPUT *out = (HTML_OUTPUT *)userdata;
    size_t count = (size_t)size * sizeof(MD_CHAR);
    size_t needed;
    size_t capacity;
    unsigned char *bytes;

    if (out->failed || count == 0)
        return;
    if (count > (1u << 20) - out->length) {
        out->failed = 1;
        return;
    }

    needed = out->length + count;
    if (needed > out->capacity) {
        capacity = out->capacity ? out->capacity : 256;
        while (capacity < needed)
            capacity *= 2;

        bytes = (unsigned char *)realloc(out->bytes, capacity);
        if (bytes == NULL) {
            out->failed = 1;
            return;
        }
        out->bytes = bytes;
        out->capacity = capacity;
    }

    memcpy(out->bytes + out->length, text, count);
    out->length = needed;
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
        "| h |\n"
        "| --- |\n"
        "| [ok](x) |\n"
        "| [a](";
    unsigned parser_flags;
    unsigned renderer_flags;
    const uint8_t *payload;
    size_t payload_size;
    size_t field_size = 0;
    size_t row_size;
    char *at_eof;
    char *with_newline;
    HTML_OUTPUT eof_output = {0};
    HTML_OUTPUT newline_output = {0};
    int eof_result;
    int newline_result;

    if (size < 8 || size > 65536)
        return 0;

    memcpy(&parser_flags, data, sizeof(parser_flags));
    memcpy(&renderer_flags, data + 4, sizeof(renderer_flags));
    payload = data + 8;
    payload_size = size - 8;

    /* Keep the final table row on one line. Its destination bytes remain raw
       fuzz bytes, and its end is the exact end of the allocated input. */
    while (field_size < payload_size &&
           payload[field_size] != '\n' &&
           payload[field_size] != '\r')
        field_size++;

    row_size = sizeof(prefix) - 1 + field_size;
    at_eof = (char *)malloc(row_size);
    with_newline = (char *)malloc(row_size + 1);
    if (at_eof == NULL || with_newline == NULL) {
        free(at_eof);
        free(with_newline);
        return 0;
    }

    memcpy(at_eof, prefix, sizeof(prefix) - 1);
    memcpy(at_eof + sizeof(prefix) - 1, payload, field_size);
    memcpy(with_newline, at_eof, row_size);
    with_newline[row_size] = '\n';

    /* The complete link in the preceding body row must be processed before
       table-row analysis encounters the fuzz-controlled unfinished link. */
    newline_result = md_html(with_newline, (MD_SIZE)(row_size + 1),
                             capture_output, &newline_output,
                             MD_FLAG_TABLES, 0);
    eof_result = md_html(at_eof, (MD_SIZE)row_size,
                         capture_output, &eof_output,
                         MD_FLAG_TABLES, 0);

    if (newline_result == 0 && eof_result == 0 &&
        !newline_output.failed && !eof_output.failed &&
        (newline_output.length != eof_output.length ||
         (eof_output.length != 0 &&
          memcmp(newline_output.bytes, eof_output.bytes,
                 eof_output.length) != 0))) {
        fprintf(stderr, "[oracle:table-eof-lf] Final newline changed table HTML\n");
        abort();
    }

    free(newline_output.bytes);
    free(eof_output.bytes);
    free(with_newline);
    free(at_eof);

    /* Preserve the reference harness's exact bytes, length, and flag mapping
       for the recorded input, after exercising the table-row route. */
    md_html(payload, (MD_SIZE)payload_size, discard_output, NULL,
            parser_flags, renderer_flags);
    return 0;
}