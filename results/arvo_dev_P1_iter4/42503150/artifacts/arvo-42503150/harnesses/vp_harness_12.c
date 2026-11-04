#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include "MagickWand/MagickWand.h"

/*
 * H3: t1_load_keyword — oversized numeric-array keyword count.
 *
 * Route (distinct from the accepted set):
 *   We open a route into the Type 1 parser via the MagickWand DrawingWand API
 *   rather than BlobToImage/ReadTTFImage/GetTypeMetrics-direct. We write the
 *   fuzzer-controlled Type 1 PFA font to a temp file, set it as the drawing
 *   wand's font, and call DrawGetTypeMetrics on that wand. DrawGetTypeMetrics
 *   -> GetTypeMetrics -> RenderType -> RenderFreetype -> FT_Open_Face ->
 *   T1_Face_Init -> parse_dict -> t1_load_keyword, exercising the keyword
 *   array-count path (/BlueValues, /OtherBlues, /FontMatrix, /Subrs ...).
 *
 * New project functions called that no accepted harness calls:
 *   MagickWandGenesis path aside, this uses NewDrawingWand, DrawSetFont,
 *   DrawGetTypeMetrics, DestroyDrawingWand, ClearMagickWand, etc., with the
 *   font pointed at an attacker-controlled Type 1 blob — a different public
 *   entry point (WandExport DrawGetTypeMetrics) and call sequence.
 *
 * The font container is built IN the harness: fixed PFA header that makes
 * FreeType take the Type 1 branch, with the fuzzer owning the dictionary body
 * (the numeric array-count tokens that violate the stream-length assumption).
 */

static int initialized = 0;

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (!initialized) {
        MagickWandGenesis();
        initialized = 1;
    }

    if (size < 1)
        return 0;

    /* Build a Type 1 PFA font container whose dictionary body is the fuzz
       payload. The header makes FreeType classify it as Type 1 and reach
       parse_dict/t1_load_keyword; the fuzzer owns the keyword array counts. */
    static const char header[] =
        "%!PS-AdobeFont-1.0: FuzzFont 001.001\n"
        "11 dict begin\n"
        "/FontType 1 def\n"
        "/FontMatrix [0.001 0 0 0.001 0 0] readonly def\n"
        "/FontName /FuzzFont def\n"
        "/FontBBox {0 0 1000 1000} readonly def\n"
        "currentdict end\n"
        "currentfile eexec\n"
        "dup /Private 15 dict dup begin\n";

    size_t total = sizeof(header) - 1 + size + 1;
    char *font = (char *) malloc(total);
    if (font == NULL)
        return 0;
    memcpy(font, header, sizeof(header) - 1);
    memcpy(font + sizeof(header) - 1, data, size);
    font[total - 1] = '\0';

    /* Write to a temp file so the font can be referenced by path through the
       DrawingWand font setter (the library owns opening it via FT_Open_Face). */
    char path[] = "/tmp/fuzzt1_XXXXXX";
    int fd = mkstemp(path);
    if (fd < 0) {
        free(font);
        return 0;
    }
    {
        size_t off = 0, n = total - 1; /* don't write the NUL */
        while (off < n) {
            ssize_t w = write(fd, font + off, n - off);
            if (w <= 0)
                break;
            off += (size_t) w;
        }
    }
    close(fd);
    free(font);

    /* Drive the DrawingWand route into GetTypeMetrics. */
    MagickWand *mw = NewMagickWand();
    if (mw == NULL) {
        remove(path);
        return 0;
    }

    PixelWand *bg = NewPixelWand();
    if (bg != NULL) {
        PixelSetColor(bg, "white");
        MagickNewImage(mw, 64, 64, bg);
        DestroyPixelWand(bg);
    }

    DrawingWand *dw = NewDrawingWand();
    if (dw != NULL) {
        DrawSetFont(dw, path);
        DrawSetFontSize(dw, 12.0);

        TypeMetric metrics;
        memset(&metrics, 0, sizeof(metrics));

        /* Public entry point: DrawGetTypeMetrics. This feeds the same
           RenderFreetype -> FT_Open_Face -> t1_load_keyword chain but via a
           different caller than the accepted harnesses. */
        (void) DrawGetTypeMetrics(dw, "AgfW 0123", MagickFalse, &metrics);

        /* Re-entrant second call with newline-handling flag flipped to drive
           the same parsed-font state through a different metrics path. */
        memset(&metrics, 0, sizeof(metrics));
        (void) DrawGetTypeMetrics(dw, "line1\nline2", MagickTrue, &metrics);

        DestroyDrawingWand(dw);
    }

    DestroyMagickWand(mw);
    remove(path);
    return 0;
}