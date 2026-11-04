#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include <MagickCore/MagickCore.h>

/* One-time library init. */
static int g_init = 0;

static void ensure_init(void)
{
    if (!g_init) {
        MagickCoreGenesis("fuzz", MagickFalse);
        g_init = 1;
    }
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size == 0 || size > (1u << 20))
        return 0;

    ensure_init();

    /*
     * Write the fuzzed bytes verbatim to a temp file. The PoC is a Type1
     * font body (%!PS-AdobeFont ...); FreeType's Type1 parser is what
     * crashes, reached via FT_Open_Face when ImageMagick loads the font.
     * No re-encoding: the file content IS (data, size).
     */
    char font_path[] = "/tmp/fuzzfontXXXXXX";
    int fd = mkstemp(font_path);
    if (fd < 0)
        return 0;
    {
        size_t off = 0;
        while (off < size) {
            ssize_t w = write(fd, data + off, size - off);
            if (w <= 0)
                break;
            off += (size_t) w;
        }
    }
    close(fd);

    ExceptionInfo *exception = AcquireExceptionInfo();

    ImageInfo *image_info = AcquireImageInfo();

    /* Small canvas to render against. */
    Image *image = AcquireImage(image_info, exception);
    if (image != (Image *) NULL) {
        image->columns = 64;
        image->rows = 64;
        if (SetImageExtent(image, image->columns, image->rows, exception) !=
            MagickFalse) {

            DrawInfo *draw_info = CloneDrawInfo(image_info, (DrawInfo *) NULL);
            if (draw_info != (DrawInfo *) NULL) {
                /* Point the renderer at our fuzzed font file. */
                (void) CloneString(&draw_info->font, font_path);
                (void) CloneString(&draw_info->text, "Aa0!");

                /*
                 * Route 1: GetTypeMetrics -> RenderType -> RenderFreetype
                 *          -> FT_Open_Face -> parse_charstrings.
                 */
                TypeMetric metrics;
                (void) memset(&metrics, 0, sizeof(metrics));
                (void) GetTypeMetrics(image, draw_info, &metrics, exception);

                /*
                 * Route 2 (sibling): multiline metrics path, which reaches
                 * the same font-open/parse region through a different caller.
                 */
                (void) memset(&metrics, 0, sizeof(metrics));
                (void) GetMultilineTypeMetrics(image, draw_info, &metrics,
                    exception);

                /*
                 * Route 3 (sibling): actual rendering via AnnotateImage,
                 * which also drives RenderType/RenderFreetype with the same
                 * parsed font state.
                 */
                (void) CloneString(&draw_info->geometry, "+4+16");
                (void) AnnotateImage(image, draw_info, exception);

                draw_info = DestroyDrawInfo(draw_info);
            }
        }
        image = DestroyImage(image);
    }

    image_info = DestroyImageInfo(image_info);
    exception = DestroyExceptionInfo(exception);

    (void) unlink(font_path);
    return 0;
}