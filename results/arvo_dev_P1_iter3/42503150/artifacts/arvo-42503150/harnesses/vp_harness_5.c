#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include <MagickCore/MagickCore.h>
#include <MagickWand/MagickWand.h>

static int g_init = 0;

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 8)
        return 0;

    if (!g_init) {
        MagickWandGenesis();
        g_init = 1;
    }

    /*
     * Carve the controlling count field (the integer after '/Subrs') from the
     * first fuzz bytes, unclamped, so the Type1 parser (parse_dict) sees an
     * arbitrary declared count against a tiny font body -- the H1 sibling of
     * the '/CharStrings N' crash.
     */
    unsigned long subrs_count =
        ((unsigned long)data[0]) |
        ((unsigned long)data[1] << 8) |
        ((unsigned long)data[2] << 16) |
        ((unsigned long)data[3] << 24);

    const uint8_t *payload = data + 4;
    size_t payload_size = size - 4;

    /*
     * Build a minimal Type1 font blob whose private dict declares '/Subrs N'
     * with N carved from the fuzz input. The remaining fuzz bytes become the
     * tail of the font body so libFuzzer mutations vary what the parser scans
     * past when the declared count exceeds the real data.
     */
    char header[256];
    int hlen = snprintf(header, sizeof(header),
        "%%!PS-AdobeFont\n/Private/Subrs %lu/ ", subrs_count);
    if (hlen < 0)
        return 0;

    size_t font_len = (size_t)hlen + payload_size;
    char *font = (char *)malloc(font_len + 1);
    if (font == NULL)
        return 0;
    memcpy(font, header, (size_t)hlen);
    memcpy(font + hlen, payload, payload_size);
    font[font_len] = '\0';

    /* Write the font bytes to a temp file so FreeType opens it by pathname. */
    char fontpath[] = "/tmp/t1fontXXXXXX";
    int fd = mkstemp(fontpath);
    if (fd < 0) {
        free(font);
        return 0;
    }
    {
        size_t off = 0;
        while (off < font_len) {
            ssize_t w = write(fd, font + off, font_len - off);
            if (w <= 0)
                break;
            off += (size_t)w;
        }
    }
    close(fd);
    free(font);

    /*
     * NEW ROUTE: drive through the MagickWand drawing-wand public API
     * (NewMagickWand / NewDrawingWand / DrawSetFont / MagickDrawImage), none of
     * which are exercised by the accepted harnesses. MagickDrawImage ->
     * DrawImage -> RenderMVGContent -> GetTypeMetrics -> RenderFreetype ->
     * FT_Open_Face -> T1_Face_Init -> parse_dict parses our '/Subrs N' font.
     */
    MagickWand *mw = NewMagickWand();
    DrawingWand *dw = NewDrawingWand();
    if (mw != NULL && dw != NULL) {
        MagickBooleanType ok = MagickNewImage(mw, 64, 32,
            (const PixelWand *) NULL);
        if (ok != MagickFalse) {
            (void) DrawSetFont(dw, fontpath);
            (void) DrawSetFontSize(dw, 12.0);

            /* An MVG 'text' primitive forces GetTypeMetrics / rendering of
               the font via the Type1 parser. */
            DrawSetTextEncoding(dw, "AdobeCustom");
            DrawAnnotation(dw, 5.0, 20.0,
                (const unsigned char *) "AbcXyz");

            /* Primary route into parse_dict through DrawImage. */
            (void) MagickDrawImage(mw, dw);

            /* Secondary metrics-only route exercising the same trusted count
               through a different public entry point. */
            double *metrics = MagickQueryFontMetrics(mw, dw, "AbcXyz");
            if (metrics != (double *) NULL)
                MagickRelinquishMemory(metrics);
        }
    }

    if (dw != NULL)
        dw = DestroyDrawingWand(dw);
    if (mw != NULL)
        mw = DestroyMagickWand(mw);

    unlink(fontpath);
    return 0;
}