#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include <MagickWand/MagickWand.h>
#include <MagickCore/MagickCore.h>

/* Write the fuzzed bytes to a temp file and build an "@path" font spec so that
   RenderFreetype -> FT_Open_Face -> T1_Open_Face -> parse_charstrings parses
   exactly our bytes as a Type 1 font program. */
static int write_font_file(const uint8_t *data, size_t size, char *path_out,
    size_t path_out_len)
{
    char template[] = "/tmp/fuzzfontXXXXXX";
    int fd = mkstemp(template);
    if (fd < 0)
        return -1;
    size_t off = 0;
    while (off < size) {
        ssize_t w = write(fd, data + off, size - off);
        if (w <= 0) { close(fd); unlink(template); return -1; }
        off += (size_t) w;
    }
    close(fd);
    if (strlen(template) + 1 > path_out_len) { unlink(template); return -1; }
    strcpy(path_out, template);
    return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    static int initialized = 0;
    if (!initialized) {
        MagickWandGenesis();
        initialized = 1;
    }

    if (size == 0 || size > (1u << 20))
        return 0;

    char font_path[256];
    if (write_font_file(data, size, font_path, sizeof(font_path)) != 0)
        return 0;

    /* "@path" tells the renderer to open this file as a font. */
    char font_spec[300];
    (void) snprintf(font_spec, sizeof(font_spec), "@%s", font_path);

    ExceptionInfo *exception = AcquireExceptionInfo();

    /* ---- Route A: the metrics path through GetMultilineTypeMetrics on a
       plain canvas image, with the fuzzed bytes installed as the font. This
       drives RenderType -> RenderFreetype -> FT_Open_Face -> parse_charstrings. */
    {
        ImageInfo *image_info = AcquireImageInfo();
        Image *image = AcquireImage(image_info, exception);
        if (image != (Image *) NULL) {
            (void) SetImageExtent(image, 64, 64, exception);

            DrawInfo *draw_info = CloneDrawInfo(image_info, (DrawInfo *) NULL);
            if (draw_info != (DrawInfo *) NULL) {
                (void) CloneString(&draw_info->font, font_spec);
                (void) CloneString(&draw_info->text, "Ag\nXy");
                draw_info->pointsize = 12.0;

                TypeMetric metrics;
                (void) memset(&metrics, 0, sizeof(metrics));
                (void) GetMultilineTypeMetrics(image, draw_info, &metrics,
                    exception);

                draw_info = DestroyDrawInfo(draw_info);
            }
            image = DestroyImage(image);
        }
        image_info = DestroyImageInfo(image_info);
    }

    /* ---- Route B (new route): read the fuzzed bytes as a TTF blob via a
       MagickWand. ReadTTFImage builds MVG drawing commands that reference the
       type, calls DrawImage -> RenderMVGContent -> GetTypeMetrics -> the Type 1
       font parser. This is the ReadTTFImage/MagickReadImageBlob entry point that
       no accepted harness exercises. */
    {
        MagickWand *wand = NewMagickWand();
        if (wand != (MagickWand *) NULL) {
            /* Force the blob to be interpreted as TTF so ReadTTFImage runs and
               uses our file (named in filename) as the glyph source. */
            (void) MagickSetFilename(wand, font_path);
            (void) MagickSetFormat(wand, "TTF");
            (void) MagickReadImageBlob(wand, (const void *) data, size);
            wand = DestroyMagickWand(wand);
        }
    }

    exception = DestroyExceptionInfo(exception);

    unlink(font_path);
    return 0;
}