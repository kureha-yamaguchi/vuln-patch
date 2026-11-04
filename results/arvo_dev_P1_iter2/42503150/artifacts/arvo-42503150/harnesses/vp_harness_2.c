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
    if (size < 8)
        return 0;

    if (g_init == 0)
    {
        MagickWandGenesis();
        g_init = 1;
    }

    /*
     * The root cause is FreeType's Type1 parser (parse_charstrings) crashing
     * on a malformed %!PS-AdobeFont blob when ImageMagick opens it as a font.
     * The anchored PoC bytes are the raw font program; write them verbatim to
     * a temp file and feed that file to the font-loading path via a NEW route:
     * the MagickWand DrawingWand API -> DrawGetTypeMetrics -> GetTypeMetrics
     * -> RenderType -> RenderFreetype -> FT_Open_Face -> parse_charstrings.
     *
     * No accepted harness uses DrawingWand / DrawGetTypeMetrics, so this opens
     * a distinct caller chain into the same vulnerable region.
     */

    char fontpath[] = "/tmp/fuzzfontXXXXXX";
    int fd = mkstemp(fontpath);
    if (fd < 0)
        return 0;

    /* Write the fuzzed (PoC) bytes verbatim -- no re-encoding. */
    {
        size_t off = 0;
        while (off < size)
        {
            ssize_t w = write(fd, data + off, size - off);
            if (w <= 0)
                break;
            off += (size_t) w;
        }
    }
    close(fd);

    /* Build "@<path>" so ImageMagick treats it as a font file. */
    char fontref[64 + sizeof(fontpath)];
    snprintf(fontref, sizeof(fontref), "@%s", fontpath);

    MagickWand *mwand = NewMagickWand();
    if (mwand == (MagickWand *) NULL)
    {
        unlink(fontpath);
        return 0;
    }

    /* Give the wand a tiny canvas so rendering paths are live. */
    PixelWand *bg = NewPixelWand();
    if (bg != (PixelWand *) NULL)
    {
        PixelSetColor(bg, "white");
        (void) MagickNewImage(mwand, 64, 32, bg);
        bg = DestroyPixelWand(bg);
    }

    DrawingWand *dwand = NewDrawingWand();
    if (dwand == (DrawingWand *) NULL)
    {
        mwand = DestroyMagickWand(mwand);
        unlink(fontpath);
        return 0;
    }

    /* Point the drawing wand's font at our malformed Type1 program. */
    (void) DrawSetFont(dwand, fontref);
    (void) DrawSetFontSize(dwand, 18.0);

    /*
     * Route 1: metrics query through the DrawingWand path.
     * This drives GetTypeMetrics on the loaded (malformed) font, reaching
     * the FreeType Type1 parser along a chain no accepted harness exercises.
     */
    TypeMetric metrics;
    MagickBooleanType ok = DrawGetTypeMetrics(dwand, "Ag", MagickFalse,
        &metrics);

    /*
     * Route 2 (same parsed state, different sink): if the metrics call
     * succeeded (font loaded cleanly), actually render text with it, driving
     * the font through the glyph-rasterisation path as well.  On the fixed
     * build where the crash is gone, this lets the fuzzer explore further.
     */
    if (ok != MagickFalse)
    {
        PixelWand *fg = NewPixelWand();
        if (fg != (PixelWand *) NULL)
        {
            PixelSetColor(fg, "black");
            (void) DrawSetFillColor(dwand, fg);
            (void) DrawAnnotation(dwand, 2.0, 20.0, (const unsigned char *)
                "Ag");
            (void) MagickDrawImage(mwand, dwand);
            fg = DestroyPixelWand(fg);
        }
    }

    /*
     * Oracle: a valid TypeMetric must have non-negative pixels-per-em when
     * the font loaded successfully.  If the library reports success yet hands
     * back a nonsensical em size, that is a correctness violation any sane
     * implementation would avoid -- report and abort so a fix that merely
     * suppressed the SEGV without validating the parsed font is still caught.
     */
    if (ok != MagickFalse)
    {
        if (metrics.pixels_per_em.x < 0.0 || metrics.pixels_per_em.y < 0.0)
        {
            fprintf(stderr, "[oracle:ppem] negative pixels-per-em from "
                "successfully loaded font: %g,%g\n",
                metrics.pixels_per_em.x, metrics.pixels_per_em.y);
            abort();
        }
    }

    dwand = DestroyDrawingWand(dwand);
    mwand = DestroyMagickWand(mwand);
    unlink(fontpath);

    return 0;
}