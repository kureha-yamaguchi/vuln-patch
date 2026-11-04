#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include <MagickCore/MagickCore.h>

/* Declarations for the route-in functions (public MagickExport API). */
extern MagickBooleanType MagickCoreGenesisInit(void);

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    static int initialized = 0;
    if (!initialized) {
        MagickCoreGenesis((char *) NULL, MagickFalse);
        initialized = 1;
    }

    if (size < 8)
        return 0;

    /* Write the fuzzed bytes verbatim to a temp file; this becomes the
       Type1 font parsed by T1_Face_Init -> parse_charstrings, exactly
       the same bytes-to-font mapping the PoC uses. */
    char fontpath[] = "/tmp/fuzzfont_XXXXXX";
    int fd = mkstemp(fontpath);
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

    Image *image = AcquireImage(image_info, exception);
    if (image != (Image *) NULL) {
        image->columns = 200;
        image->rows = 80;
        if (SetImageExtent(image, image->columns, image->rows, exception) !=
            MagickFalse) {
            DrawInfo *draw_info = CloneDrawInfo(image_info, (DrawInfo *) NULL);
            if (draw_info != (DrawInfo *) NULL) {
                /* Point the font at our fuzzed file: the '@' prefix makes
                   RenderFreetype feed draw_info->font+1 straight to
                   FT_Open_Face -> T1_Face_Init -> parse_charstrings. */
                char ref[sizeof(fontpath) + 2];
                ref[0] = '@';
                memcpy(ref + 1, fontpath, sizeof(fontpath));
                (void) CloneString(&draw_info->font, ref);

                (void) CloneString(&draw_info->text,
                    "The quick brown fox\njumped over\nthe lazy dog");

                /* ROUTE-IN: FormatMagickCaption internally invokes
                   GetTypeMetrics / GetMultilineTypeMetrics, driving the
                   Type1 parse through a path none of the existing
                   harnesses exercise. */
                TypeMetric metrics;
                char *caption = (char *) NULL;
                (void) CloneString(&caption,
                    "The quick brown fox jumped over the lazy dog");

                draw_info->pointsize = 18.0;
                draw_info->gravity = NorthWestGravity;

                (void) FormatMagickCaption(image, draw_info, MagickTrue,
                    &metrics, &caption, exception);

                if (caption != (char *) NULL)
                    caption = DestroyString(caption);

                /* Secondary route via the single-line metric path over the
                   same loaded font state. */
                (void) memset(&metrics, 0, sizeof(metrics));
                (void) GetMultilineTypeMetrics(image, draw_info, &metrics,
                    exception);

                draw_info = DestroyDrawInfo(draw_info);
            }
        }
        image = DestroyImage(image);
    }

    image_info = DestroyImageInfo(image_info);
    exception = DestroyExceptionInfo(exception);

    (void) unlink(fontpath);
    return 0;
}