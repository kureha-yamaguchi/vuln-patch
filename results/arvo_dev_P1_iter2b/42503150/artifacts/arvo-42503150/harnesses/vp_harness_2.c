#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include <MagickWand/MagickWand.h>

static int g_init = 0;

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 8 || size > (1u << 20))
        return 0;

    if (!g_init) {
        MagickWandGenesis();
        g_init = 1;
    }

    /* Write the fuzzed bytes (a candidate Type1/PFA font) to a temp file so
       that FreeType's FT_Open_Face -> T1_Face_Init -> parse_dict ->
       parse_charstrings parse our fuzzed data. */
    char tmpl[] = "/tmp/fz_t1_XXXXXX";
    int fd = mkstemp(tmpl);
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

    /* Build a wand + drawing wand and point its font at the fuzzed file.
       DrawGetTypeMetrics is a MagickWand public entry point not exercised by
       the existing harnesses; it routes into GetTypeMetrics -> RenderType ->
       RenderFreetype -> FT_Open_Face on the chosen font. */
    MagickWand *wand = NewMagickWand();
    if (wand == (MagickWand *) NULL) {
        unlink(tmpl);
        return 0;
    }

    /* Give the wand a small canvas so that image operations have an image. */
    PixelWand *bg = NewPixelWand();
    if (bg != (PixelWand *) NULL)
        (void) PixelSetColor(bg, "white");
    (void) MagickNewImage(wand, 64, 32, bg);
    if (bg != (PixelWand *) NULL)
        bg = DestroyPixelWand(bg);

    DrawingWand *dwand = NewDrawingWand();
    if (dwand == (DrawingWand *) NULL) {
        wand = DestroyMagickWand(wand);
        unlink(tmpl);
        return 0;
    }

    /* Prefix the font path with '@' is NOT needed here: DrawSetFont takes a
       plain font name/path which RenderFreetype uses as the pathname given to
       FT_Open_Face. */
    (void) DrawSetFont(dwand, tmpl);
    (void) DrawSetFontSize(dwand, 18.0);

    /* Text to measure - carve a short string out of the input tail so the
       fuzzer can vary it; fall back to a constant when nothing usable. */
    char text[64];
    {
        size_t n = size < 32 ? size : 32;
        size_t j = 0, i;
        for (i = 0; i < n; i++) {
            unsigned char c = data[i];
            if (c >= 0x20 && c < 0x7f && c != '\'' && c != '\\')
                text[j++] = (char) c;
            if (j >= sizeof(text) - 1)
                break;
        }
        if (j == 0) {
            const char *d = "AbcDef123";
            memcpy(text, d, strlen(d) + 1);
        } else {
            text[j] = '\0';
        }
    }

    /* Primary route: DrawGetTypeMetrics. This clones the drawing info,
       sets it on an annotate DrawInfo, and calls GetTypeMetrics, which
       drives RenderFreetype->FT_Open_Face on our Type1 font file, reaching
       parse_charstrings along a path the existing harnesses do not take. */
    TypeMetric metrics;
    memset(&metrics, 0, sizeof(metrics));
    (void) DrawGetTypeMetrics(dwand, text, MagickFalse, &metrics);

    /* Secondary drive: also exercise the multiline metrics path through the
       same font, so mutations that only trip the newline-splitting path get
       covered as well. */
    memset(&metrics, 0, sizeof(metrics));
    (void) DrawGetTypeMetrics(dwand, text, MagickTrue, &metrics);

    /* Tertiary: actually render the annotation onto the image, driving the
       glyph-outline tracing path (TraceMoveTo/TraceLineTo etc.) in addition
       to metric collection. */
    (void) DrawSetFillColor(dwand, (PixelWand *) NULL);
    (void) DrawAnnotation(dwand, 2.0, 20.0, (const unsigned char *) text);
    (void) MagickDrawImage(wand, dwand);

    dwand = DestroyDrawingWand(dwand);
    wand = DestroyMagickWand(wand);
    unlink(tmpl);
    return 0;
}