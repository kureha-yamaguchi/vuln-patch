#include <stdint.h>
#include <stdlib.h>
#include "md4c-html.h"

#include <stdio.h>
#include <string.h>

struct output {
    MD_CHAR *bytes;
    size_t size;
    size_t capacity;
    int failed;
};

static void
collect_output(const MD_CHAR *text, MD_SIZE size, void *userdata)
{
    struct output *out = (struct output *)userdata;
    size_t n = (size_t)size;

    if (out->failed || n > SIZE_MAX - out->size) {
        out->failed = 1;
        return;
    }
    if (n > out->capacity - out->size) {
        size_t needed = out->size + n;
        size_t capacity = out->capacity ? out->capacity : 64;
        MD_CHAR *p;

        while (capacity < needed) {
            if (capacity > SIZE_MAX / 2 / sizeof(MD_CHAR)) {
                capacity = needed;
                break;
            }
            capacity *= 2;
        }
        if (capacity > SIZE_MAX / sizeof(MD_CHAR)) {
            out->failed = 1;
            return;
        }
        p = (MD_CHAR *)realloc(out->bytes, capacity * sizeof(MD_CHAR));
        if (p == NULL) {
            out->failed = 1;
            return;
        }
        out->bytes = p;
        out->capacity = capacity;
    }
    if (n != 0)
        memcpy(out->bytes + out->size, text, n * sizeof(MD_CHAR));
    out->size += n;
}

static void
discard_output(const MD_CHAR *text, MD_SIZE size, void *userdata)
{
    (void)text;
    (void)size;
    (void)userdata;
}

static int
same_output(const struct output *a, const struct output *b)
{
    return !a->failed && !b->failed &&
           a->size == b->size &&
           (a->size == 0 ||
            memcmp(a->bytes, b->bytes,
                   a->size * sizeof(MD_CHAR)) == 0);
}

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    unsigned int parser_flags, renderer_flags;

    if (size < 8)
        return 0;

    /* Preserve the reference target's flag and input-byte mapping. */
    memcpy(&parser_flags, data, sizeof(parser_flags));
    memcpy(&renderer_flags, data + 4, sizeof(renderer_flags));

    if (sizeof(MD_CHAR) == 1 && size >= 9) {
        size_t destination_size = (size_t)data[8];
        uint8_t *candidate;
        struct output bom = {0}, rebased = {0};
        int bom_result, rebased_result;

        if (destination_size > size - 9)
            destination_size = size - 9;

        /* No terminator or closing ')' follows the fuzz-controlled destination. */
        candidate = (uint8_t *)malloc(7 + destination_size);
        if (candidate != NULL) {
            static const uint8_t prefix[7] = {
                0xef, 0xbb, 0xbf, '[', 'a', ']', '('
            };
            size_t i;
            int simple_destination = 1;

            memcpy(candidate, prefix, sizeof(prefix));
            memcpy(candidate + sizeof(prefix), data + 9, destination_size);

            bom_result = md_html((const MD_CHAR *)candidate,
                                 (MD_SIZE)(7 + destination_size),
                                 collect_output, &bom, 0,
                                 MD_HTML_FLAG_SKIP_UTF8_BOM);
            rebased_result = md_html((const MD_CHAR *)(candidate + 3),
                                     (MD_SIZE)(4 + destination_size),
                                     collect_output, &rebased, 0,
                                     MD_HTML_FLAG_SKIP_UTF8_BOM);

            if (bom_result == 0 && rebased_result == 0 &&
                !bom.failed && !rebased.failed &&
                !same_output(&bom, &rebased)) {
                fprintf(stderr,
                        "[oracle:bom-rebase] BOM-skipped rendering differs from rebased input\n");
                abort();
            }

            /* With an alphanumeric destination and no ')', both forms must
             * render the same literal text: escaping '[' prevents link parsing. */
            for (i = 0; i < destination_size; ++i) {
                uint8_t ch = candidate[7 + i];
                if (!((ch >= 'a' && ch <= 'z') ||
                      (ch >= 'A' && ch <= 'Z') ||
                      (ch >= '0' && ch <= '9'))) {
                    simple_destination = 0;
                    break;
                }
            }
            if (simple_destination && bom_result == 0 && !bom.failed) {
                uint8_t *literal = (uint8_t *)malloc(8 + destination_size);
                if (literal != NULL) {
                    struct output escaped = {0};
                    int escaped_result;

                    memcpy(literal, prefix, 3);
                    literal[3] = '\\';
                    memcpy(literal + 4, prefix + 3, 4);
                    memcpy(literal + 8, candidate + 7, destination_size);
                    escaped_result = md_html(
                        (const MD_CHAR *)literal,
                        (MD_SIZE)(8 + destination_size),
                        collect_output, &escaped, 0,
                        MD_HTML_FLAG_SKIP_UTF8_BOM);

                    if (escaped_result == 0 && !escaped.failed &&
                        !same_output(&bom, &escaped)) {
                        fprintf(stderr,
                                "[oracle:unterminated-link] malformed link differs from literal text\n");
                        abort();
                    }
                    free(escaped.bytes);
                    free(literal);
                }
            }

            free(bom.bytes);
            free(rebased.bytes);
            free(candidate);
        }
    }

    /* Anchor: pass the original PoC's remaining bytes and exact length. */
    md_html((const MD_CHAR *)(data + 8), (MD_SIZE)(size - 8),
            discard_output, NULL, parser_flags, renderer_flags);
    return 0;
}