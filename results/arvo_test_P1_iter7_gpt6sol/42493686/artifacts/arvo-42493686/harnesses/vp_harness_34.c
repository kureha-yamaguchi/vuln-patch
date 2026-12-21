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
} Output;

static void
capture_output(const MD_CHAR *text, MD_SIZE size, void *userdata)
{
    Output *out = (Output *)userdata;
    size_t bytes;
    size_t needed;
    unsigned char *grown;

    if (out->failed)
        return;
    if ((size_t)size > SIZE_MAX / sizeof(MD_CHAR)) {
        out->failed = 1;
        return;
    }

    bytes = (size_t)size * sizeof(MD_CHAR);
    if (bytes > (1u << 20) - out->length) {
        out->failed = 1;
        return;
    }
    needed = out->length + bytes;

    if (needed > out->capacity) {
        grown = (unsigned char *)realloc(out->bytes, needed);
        if (grown == NULL) {
            out->failed = 1;
            return;
        }
        out->bytes = grown;
        out->capacity = needed;
    }

    if (bytes != 0)
        memcpy(out->bytes + out->length, text, bytes);
    out->length = needed;
}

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
    char *out;

    if (size < 8 || size > 65536)
        return 0;

    memcpy(&parser_flags, data, sizeof(parser_flags));
    memcpy(&renderer_flags, data + 4, sizeof(renderer_flags));

    if (size >= 9) {
        static const char prefix[] = "| h |\n| --- |\n| [a](";
        size_t fragment = data[8];
        size_t document_size;
        unsigned char *with_newline;
        unsigned char *with_closer;
        Output a = {0}, b = {0};
        int result_a, result_b;

        if (fragment > size - 9)
            fragment = size - 9;
        document_size = sizeof(prefix) - 1 + fragment;

        with_newline = (unsigned char *)malloc(document_size + 64);
        with_closer = (unsigned char *)malloc(document_size + 64);
        if (with_newline != NULL && with_closer != NULL) {
            memcpy(with_newline, prefix, sizeof(prefix) - 1);
            memcpy(with_closer, prefix, sizeof(prefix) - 1);
            memcpy(with_newline + sizeof(prefix) - 1, data + 9, fragment);
            memcpy(with_closer + sizeof(prefix) - 1, data + 9, fragment);

            /*
             * The two documents have identical bytes and identical declared
             * lengths. Only bytes outside that length differ. A table-row
             * link ending at EOF must not depend on either padding value.
             */
            memset(with_newline + document_size, '\n', 64);
            memset(with_closer + document_size, ')', 64);

            result_a = md_html((const MD_CHAR *)with_newline,
                               (MD_SIZE)document_size, capture_output, &a,
                               MD_FLAG_TABLES, 0);
            result_b = md_html((const MD_CHAR *)with_closer,
                               (MD_SIZE)document_size, capture_output, &b,
                               MD_FLAG_TABLES, 0);

            if (result_a == 0 && result_b == 0 &&
                !a.failed && !b.failed &&
                (a.length != b.length ||
                 (a.length != 0 &&
                  memcmp(a.bytes, b.bytes, a.length) != 0))) {
                fprintf(stderr,
                        "[oracle:table-row-eof] output depends on bytes past input_size\n");
                abort();
            }
        }

        free(a.bytes);
        free(b.bytes);
        free(with_newline);
        free(with_closer);
    }

    /* Preserve the reference harness's PoC-to-API mapping. */
    out = (char *)malloc((size - 8) * 3);
    if (out != NULL) {
        md_html((const MD_CHAR *)(data + 8), (MD_SIZE)(size - 8),
                process_output, out, parser_flags, renderer_flags);
        free(out);
    }

    return 0;
}