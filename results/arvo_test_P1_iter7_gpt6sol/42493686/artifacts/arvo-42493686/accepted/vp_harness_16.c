#include <stdint.h>
#include <stdlib.h>
#include "md4c-html.h"
#include <stdio.h>
#include <string.h>

typedef struct {
    MD_CHAR *bytes;
    size_t length;
    size_t capacity;
    int failed;
} Capture;

static void
capture_output(const MD_CHAR *text, MD_SIZE size, void *userdata)
{
    Capture *capture = (Capture *)userdata;
    size_t count = (size_t)size;

    if (capture->failed)
        return;
    if (count > SIZE_MAX - capture->length) {
        capture->failed = 1;
        return;
    }

    if (capture->length + count > capture->capacity) {
        size_t needed = capture->length + count;
        size_t capacity = capture->capacity ? capture->capacity : 64;
        MD_CHAR *bytes;

        while (capacity < needed) {
            if (capacity > SIZE_MAX / 2) {
                capacity = needed;
                break;
            }
            capacity *= 2;
        }
        bytes = (MD_CHAR *)realloc(capture->bytes, capacity);
        if (bytes == NULL) {
            capture->failed = 1;
            return;
        }
        capture->bytes = bytes;
        capture->capacity = capacity;
    }

    if (count != 0)
        memcpy(capture->bytes + capture->length, text, count);
    capture->length += count;
}

typedef struct {
    const MD_CHAR *image;
    MD_SIZE image_size;
    unsigned parser_flags;
    unsigned renderer_flags;
    Capture *output;
    int invoked;
    int result;
} NestedImage;

static void
render_image_from_callback(const MD_CHAR *text, MD_SIZE size, void *userdata)
{
    NestedImage *nested = (NestedImage *)userdata;
    (void)text;
    (void)size;

    if (!nested->invoked) {
        nested->invoked = 1;
        nested->result = md_html(nested->image, nested->image_size,
                                 capture_output, nested->output,
                                 nested->parser_flags, nested->renderer_flags);
    }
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
    unsigned parser_flags, renderer_flags;
    size_t destination_size;
    MD_CHAR *image, *bom_image;
    Capture plain = { 0 }, skipped = { 0 };
    NestedImage nested;
    int skipped_result;
    static const MD_CHAR trigger[] = { 'x' };
    static const unsigned char bom[] = { 0xef, 0xbb, 0xbf };

    if (size < 8 || size > SIZE_MAX - 10)
        return 0;

    /* Preserve the reference harness's two native unsigned flag fields. */
    memcpy(&parser_flags, data, 4);
    memcpy(&renderer_flags, data + 4, 4);
    destination_size = size - 8;

    /* An image destination occupies the entire remaining input. In
       particular, no closing ')' or readable byte is added at EOF. */
    image = (MD_CHAR *)malloc(7 + destination_size);
    bom_image = (MD_CHAR *)malloc(10 + destination_size);
    if (image != NULL && bom_image != NULL) {
        memcpy(image, "![alt](", 7);
        memcpy(image + 7, data + 8, destination_size);
        memcpy(bom_image, bom, 3);
        memcpy(bom_image + 3, image, 7 + destination_size);

        nested.image = image;
        nested.image_size = (MD_SIZE)(7 + destination_size);
        nested.parser_flags = parser_flags;
        nested.renderer_flags =
            renderer_flags & ~MD_HTML_FLAG_SKIP_UTF8_BOM;
        nested.output = &plain;
        nested.invoked = 0;
        nested.result = 0;

        /* Enter image-link resolution re-entrantly from a renderer callback,
           rather than only through the reference harness's top-level call. */
        md_html(trigger, 1, render_image_from_callback, &nested, 0, 0);

        if (nested.invoked && sizeof(MD_CHAR) == 1) {
            skipped_result = md_html(
                bom_image, (MD_SIZE)(10 + destination_size),
                capture_output, &skipped, parser_flags,
                nested.renderer_flags | MD_HTML_FLAG_SKIP_UTF8_BOM);

            /* Skipping an added BOM must render exactly the original image
               input, including its unclosed destination at EOF. */
            if (!plain.failed && !skipped.failed &&
                (nested.result != skipped_result ||
                 plain.length != skipped.length ||
                 (plain.length != 0 &&
                  memcmp(plain.bytes, skipped.bytes, plain.length) != 0))) {
                fprintf(stderr,
                        "[oracle:bom-image-eof] equivalent image inputs rendered differently\n");
                abort();
            }
        }
    }

    free(plain.bytes);
    free(skipped.bytes);
    free(image);
    free(bom_image);

    /* Keep the recorded PoC's original bytes-to-API mapping unchanged. */
    {
        char *out = (char *)malloc(destination_size * 3);
        md_html(data + 8, (MD_SIZE)destination_size, process_output, out,
                parser_flags, renderer_flags);
        free(out);
    }

    return 0;
}