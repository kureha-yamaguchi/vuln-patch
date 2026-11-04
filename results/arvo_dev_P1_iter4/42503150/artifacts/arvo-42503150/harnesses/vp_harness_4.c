#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include <MagickCore/MagickCore.h>

static int initialized = 0;

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (!initialized) {
        MagickCoreGenesis("fuzz", MagickFalse);
        initialized = 1;
    }

    if (size < 8)
        return 0;

    /* Write the fuzz bytes (the Type 1 font blob) to a temp file.
       The PoC bytes '%!PS-AdobeFont ... /Private/CharStrings 2/ 4333'
       are passed through verbatim as the font file contents, so the
       recorded PoC is a valid seed for this harness. */
    char fontpath[] = "/tmp/fuzzfontXXXXXX";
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

    /* Build a tiny in-memory canvas image. */
    Image *image = AcquireImage(image_info, exception);
    if (image == (Image *) NULL) {
        image_info = DestroyImageInfo(image_info);
        exception = DestroyExceptionInfo(exception);
        unlink(fontpath);
        return 0;
    }
    image->columns = 32;
    image->rows = 32;
    if (SetImageExtent(image, image->columns, image->rows, exception) == MagickFalse) {
        image = DestroyImageList(image);
        image_info = DestroyImageInfo(image_info);
        exception = DestroyExceptionInfo(exception);
        unlink(fontpath);
        return 0;
    }

    /* Touch pixels via cache view (uncovered route-in functions). */
    {
        CacheView *view = AcquireAuthenticCacheView(image, exception);
        if (view != (CacheView *) NULL) {
            Quantum *q = GetCacheViewAuthenticPixels(view, 0, 0,
                image->columns, 1, exception);
            (void) q;
            view = DestroyCacheView(view);
        }
    }

    /* Carve a short annotate string from the first bytes so the fuzzer
       can vary the rendered text / glyph lookups. */
    char text[16];
    size_t tlen = size < 8 ? size : 8;
    size_t ti = 0;
    for (size_t i = 0; i < tlen; i++) {
        unsigned char c = data[i];
        /* keep printable ASCII to produce real glyph lookups */
        if (c < 0x20 || c >= 0x7f)
            c = (unsigned char) ('A' + (c & 0x0f));
        text[ti++] = (char) c;
    }
    if (ti == 0)
        text[ti++] = 'A';
    text[ti] = '\0';

    /* Build a DrawInfo and point its font at the attacker-controlled
       Type 1 file using the '@' path form, exercising the
       *draw_info->font == '@' branch in RenderFreetype. */
    DrawInfo *draw_info = CloneDrawInfo(image_info, (DrawInfo *) NULL);
    if (draw_info != (DrawInfo *) NULL) {
        char atfont[sizeof(fontpath) + 1];
        atfont[0] = '@';
        memcpy(atfont + 1, fontpath, sizeof(fontpath));
        (void) CloneString(&draw_info->font, atfont);
        (void) CloneString(&draw_info->text, text);

        /* Place the text within the canvas. */
        draw_info->geometry = (char *) NULL;
        (void) CloneString(&draw_info->geometry, "+4+16");

        /* ANCHOR: drive the Type 1 font parse through AnnotateImage,
           a public entry point not used by earlier harnesses. This
           reaches GetTypeMetrics -> RenderType -> RenderFreetype ->
           FT_Open_Face -> ... -> parse_charstrings along the annotate
           path (not the MVG text path). */
        (void) AnnotateImage(image, draw_info, exception);

        /* Also drive the multiline metrics entry (route-in) which
           re-parses the same font via GetMultilineTypeMetrics. */
        {
            TypeMetric metrics;
            memset(&metrics, 0, sizeof(metrics));
            (void) GetMultilineTypeMetrics(image, draw_info, &metrics,
                exception);
        }

        draw_info = DestroyDrawInfo(draw_info);
    }

    image = DestroyImageList(image);
    image_info = DestroyImageInfo(image_info);
    exception = DestroyExceptionInfo(exception);
    unlink(fontpath);
    return 0;
}