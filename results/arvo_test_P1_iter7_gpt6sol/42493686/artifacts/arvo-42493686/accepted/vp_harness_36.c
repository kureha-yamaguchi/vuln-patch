#include <stdint.h>
#include <stdlib.h>
#include "md4c-html.h"

#include <stdio.h>
#include <string.h>

struct output {
    char *bytes;
    size_t length;
    size_t capacity;
    int overflow;
};

static void
process_output(const MD_CHAR *text, MD_SIZE size, void *userdata)
{
    struct output *out = (struct output *)userdata;

    if (out == NULL || out->overflow)
        return;
    if ((size_t)size > out->capacity - out->length) {
        out->overflow = 1;
        return;
    }

    memcpy(out->bytes + out->length, text, (size_t)size);
    out->length += (size_t)size;
}

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    static const char prefix[] = "| h |\n| --- |\n| [a](";
    unsigned int parser_flags, renderer_flags;
    const uint8_t *payload;
    size_t payload_size, field_size, document_size, capacity;
    char *left, *right;
    struct output a, b;
    int ra, rb;

    if (size < 9 || size > 32768)
        return 0;

    memcpy(&parser_flags, data, sizeof(parser_flags));
    memcpy(&renderer_flags, data + 4, sizeof(renderer_flags));
    payload = data + 8;
    payload_size = size - 8;

    /*
     * Keep the table syntax fixed. The destination is taken verbatim from
     * the fuzz input; its first byte can select a one-byte destination or
     * leave the entire remaining input as the unfinished final row.
     */
    field_size = (payload[0] & 1) ? 1 : payload_size;
    document_size = sizeof(prefix) - 1 + field_size;
    capacity = document_size * 16 + 512;

    left = (char *)malloc(document_size + 16);
    right = (char *)malloc(document_size + 16);
    a.bytes = (char *)malloc(capacity);
    b.bytes = (char *)malloc(capacity);
    if (left == NULL || right == NULL || a.bytes == NULL || b.bytes == NULL) {
        free(left);
        free(right);
        free(a.bytes);
        free(b.bytes);
        return 0;
    }

    memcpy(left, prefix, sizeof(prefix) - 1);
    memcpy(left + sizeof(prefix) - 1, payload, field_size);
    memcpy(right, left, document_size);

    /*
     * Both calls supply exactly the same document and length. Only bytes
     * outside that length differ. A parser must not let those bytes decide
     * whether the final table-row link has a closing ')'.
     */
    memset(left + document_size, 'z', 16);
    memset(right + document_size, 'z', 16);
    left[document_size] = ')';

    a.length = b.length = 0;
    a.capacity = b.capacity = capacity;
    a.overflow = b.overflow = 0;

    ra = md_html(left, (MD_SIZE)document_size, process_output, &a,
                 MD_FLAG_TABLES, 0);
    rb = md_html(right, (MD_SIZE)document_size, process_output, &b,
                 MD_FLAG_TABLES, 0);

    if (!a.overflow && !b.overflow &&
        (ra != rb ||
         (ra == 0 && (a.length != b.length ||
                      memcmp(a.bytes, b.bytes, a.length) != 0)))) {
        fprintf(stderr,
                "[oracle:table-eof-padding] identical length-bounded table rows rendered differently\n");
        abort();
    }

    free(left);
    free(right);
    free(a.bytes);
    free(b.bytes);

    /* Preserve the reference harness's exact PoC bytes-to-API mapping. */
    md_html(payload, (MD_SIZE)payload_size, process_output, NULL,
            parser_flags, renderer_flags);
    return 0;
}