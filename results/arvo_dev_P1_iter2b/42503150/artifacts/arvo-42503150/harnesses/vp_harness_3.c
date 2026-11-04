#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include "MagickCore/MagickCore.h"

static int wrote_font(const uint8_t *data, size_t size, char *path_out,
                      size_t path_len)
{
    char tmpl[] = "/tmp/fuzzfontXXXXXX";
    int fd = mkstemp(tmpl);
    if (fd < 0)
        return 0;
    size_t off = 0;
    while (off < size) {
        ssize_t w = write(fd, data + off, size - off);
        if (w <= 0) {
            close(fd);
            unlink(tmpl);
            return 0;
        }
        off += (size_t) w;
    }
    close(fd);
    strncpy(path_out, tmpl, path_len - 1);
    path_out[path_len - 1] = '\0';
    return 1;
}

static int initialized = 0;

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 4)
        return 0;

    if (!initialized) {
        MagickCoreGenesis("fuzz", MagickFalse);
        initialized = 1;
    }

    /*
     * Anchor: the fuzzed bytes ARE the Type1 font file. The known crash is
     * in FreeType's parse_charstrings while T1_Face_Init parses this font,
     * invoked when ImageMagick computes type metrics for a font load.
     *
     * New route: reach GetTypeMetrics via FormatMagickCaption, an uncovered
     * public entry point (MagickCore/annotate.c:622) that no accepted
     * harness drives. FormatMagickCaption internally repeatedly calls
     * GetTypeMetrics on the caption text, which triggers RenderType ->
     * RenderFreetype -> FT_Open_Face on the font file. This drives the same
     * font-parsing root cause through a different caller chain.
     */

    char font_path[256];
    if (!wrote_font(data, size, font_path, sizeof(font_path)))
        return 0;

    ExceptionInfo *exception = AcquireExceptionInfo();
    ImageInfo *image_info = AcquireImageInfo();

    Image *image = AcquireImage(image_info, exception);
    if (image == (Image *) NULL) {
        image_info = DestroyImageInfo(image_info);
        exception = DestroyExceptionInfo(exception);
        unlink(font_path);
        return 0;
    }

    /* A modest canvas so caption wrapping has a real width to work against. */
    image->columns = 200;
    image->rows = 100;
    if (SetImageExtent(image, image->columns, image->rows, exception) ==
        MagickFalse) {
        image = DestroyImage(image);
        image_info = DestroyImageInfo(image_info);
        exception = DestroyExceptionInfo(exception);
        unlink(font_path);
        return 0;
    }

    DrawInfo *draw_info = CloneDrawInfo(image_info, (DrawInfo *) NULL);
    if (draw_info == (DrawInfo *) NULL) {
        image = DestroyImage(image);
        image_info = DestroyImageInfo(image_info);
        exception = DestroyExceptionInfo(exception);
        unlink(font_path);
        return 0;
    }

    /* Point the font at the fuzzed Type1 file -> FT_Open_Face parses it. */
    (void) CloneString(&draw_info->font, font_path);
    draw_info->pointsize = 18.0;

    /* Supply some text to lay out so wrapping logic iterates. */
    (void) CloneString(&draw_info->text,
        "The quick brown fox jumps over the lazy dog");

    TypeMetric metrics;
    memset(&metrics, 0, sizeof(metrics));

    /*
     * FormatMagickCaption: route-in that fits text into the image box by
     * repeatedly measuring with GetTypeMetrics. This reaches the same
     * font-parse region as the recorded PoC but via a caller the accepted
     * set does not exercise.
     */
    char *caption = (char *) NULL;
    (void) CloneString(&caption,
        "The quick brown fox jumps over the lazy dog "
        "and keeps running past the end of the line");

    (void) FormatMagickCaption(image, draw_info, MagickTrue, &metrics,
        &caption, exception);

    if (caption != (char *) NULL)
        caption = DestroyString(caption);

    /*
     * Also drive GetMultilineTypeMetrics directly on the same parsed font
     * to exercise a second, distinct caller of the metrics path (another
     * uncovered route into RenderType/RenderFreetype).
     */
    {
        TypeMetric m2;
        memset(&m2, 0, sizeof(m2));
        (void) CloneString(&draw_info->text, "line one\nline two\nline three");
        (void) GetMultilineTypeMetrics(image, draw_info, &m2, exception);
    }

    draw_info = DestroyDrawInfo(draw_info);
    image = DestroyImage(image);
    image_info = DestroyImageInfo(image_info);
    exception = DestroyExceptionInfo(exception);
    unlink(font_path);

    return 0;
}