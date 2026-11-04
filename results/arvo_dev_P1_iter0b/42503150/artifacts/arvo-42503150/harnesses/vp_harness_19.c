#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include <MagickCore/MagickCore.h>

/*
 * Root cause under test: Type1 font parsing (parse_charstrings/parse_dict in
 * FreeType's t1load.c) trusts an attacker-controlled count field (e.g.
 * "/CharStrings 2") and overruns while FT_Open_Face() loads the font dict.
 *
 * The already-covered path reaches this via:
 *   BlobToImage -> ReadTTFImage -> DrawImage -> GetTypeMetrics ->
 *   RenderFreetype -> FT_Open_Face -> parse_charstrings
 *
 * This harness routes the SAME font bytes into the SAME FreeType region along
 * a DIFFERENT entry/call sequence: we make a real DrawInfo whose font points at
 * the fuzzed bytes written to disk (the '@file' convention RenderFreetype
 * honours), then drive type-metric queries directly:
 *   GetTypeMetrics / GetMultilineTypeMetrics / AnnotateImage
 * each of which independently funnels into RenderType -> RenderFreetype ->
 * FT_Open_Face. The stack to any fault therefore differs from the TTF-coder
 * path, and we add a metamorphic oracle no sanitizer performs.
 */

static int g_init = 0;

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 8 || size > (1u << 20))
        return 0;

    if (!g_init) {
        MagickCoreGenesis("fuzz", MagickFalse);
        g_init = 1;
    }

    /* Write the fuzzed bytes verbatim to a temp file so they are loaded as a
       font by FreeType via FT_Open_Face. No re-encoding: the PoC bytes become
       the font file exactly (same bytes-to-API mapping as a blob). */
    char tmpl[] = "/tmp/fz_t1_XXXXXX";
    int fd = mkstemp(tmpl);
    if (fd < 0)
        return 0;
    {
        size_t off = 0;
        while (off < size) {
            ssize_t w = write(fd, data + off, size - off);
            if (w <= 0) break;
            off += (size_t) w;
        }
    }
    close(fd);

    ExceptionInfo *exception = AcquireExceptionInfo();

    ImageInfo *image_info = AcquireImageInfo();
    Image *image = AcquireImage(image_info, exception);
    if (image == (Image *) NULL) {
        image_info = DestroyImageInfo(image_info);
        exception = DestroyExceptionInfo(exception);
        unlink(tmpl);
        return 0;
    }
    /* Give the canvas a modest size so metric rendering has somewhere to draw. */
    image->columns = 64;
    image->rows = 32;
    (void) SetImageExtent(image, image->columns, image->rows, exception);

    DrawInfo *draw_info = CloneDrawInfo(image_info, (DrawInfo *) NULL);
    if (draw_info == (DrawInfo *) NULL) {
        image = DestroyImage(image);
        image_info = DestroyImageInfo(image_info);
        exception = DestroyExceptionInfo(exception);
        unlink(tmpl);
        return 0;
    }

    /* Point the font at our fuzzed file. RenderFreetype strips a leading '@'
       and treats the rest as a pathname for FT_Open_Face. We set the font to
       the raw path (no '@') which RenderFreetype uses directly. */
    if (draw_info->font != (char *) NULL)
        draw_info->font = DestroyString(draw_info->font);
    draw_info->font = ConstantString(tmpl);

    /* Some text to measure; multiline to exercise GetMultilineTypeMetrics. */
    if (draw_info->text != (char *) NULL)
        draw_info->text = DestroyString(draw_info->text);
    draw_info->text = ConstantString("Ag\nbY");

    draw_info->pointsize = 18.0;
    draw_info->render = MagickFalse;

    /* --- Entry path 1: single-line type metrics (GetTypeMetrics). --- */
    TypeMetric m1;
    (void) memset(&m1, 0, sizeof(m1));
    MagickBooleanType ok1 = GetTypeMetrics(image, draw_info, &m1, exception);

    /* --- Entry path 2: multiline type metrics (GetMultilineTypeMetrics).
       Different caller sequence into RenderType -> RenderFreetype. --- */
    TypeMetric m2;
    (void) memset(&m2, 0, sizeof(m2));
    MagickBooleanType ok2 = GetMultilineTypeMetrics(image, draw_info, &m2,
        exception);

    /*
     * Metamorphic oracle: for ANY correct font/metrics implementation, the
     * bounding height of multi-line text ("Ag\nbY", two lines) must be at
     * least the single-line text height when both measurements succeed with
     * the same font and point size. A fix that merely suppresses the SEGV but
     * leaves the parser returning garbage metrics (e.g. negative/huge extents
     * from a partially-parsed CharStrings dict) will violate this.
     */
    if (ok1 != MagickFalse && ok2 != MagickFalse) {
        /* Guard against NaN / absurd values that indicate a rejected or
           garbage parse; only assert the relation on finite, sane numbers. */
        double h1 = m1.height, h2 = m2.height;
        int finite1 = (h1 == h1) && (h1 > -1e12) && (h1 < 1e12);
        int finite2 = (h2 == h2) && (h2 > -1e12) && (h2 < 1e12);
        if (finite1 && finite2 && h1 > 0.0 && h2 > 0.0) {
            /* Two text lines cannot measure shorter than one line (allow a
               small epsilon for rounding). */
            if (h2 + 1.0 < h1) {
                fprintf(stderr,
                    "[oracle:multiline_shorter_than_single] "
                    "single-line height=%g exceeds two-line height=%g\n",
                    h1, h2);
                abort();
            }
        }
        /* Width must be non-negative for successful metrics. */
        if (finite1 && m1.width < -1.0) {
            fprintf(stderr,
                "[oracle:negative_width] successful GetTypeMetrics returned "
                "negative width=%g\n", m1.width);
            abort();
        }
    }

    /* --- Entry path 3: full annotation (AnnotateImage) with rendering on.
       Yet another caller sequence into RenderType -> RenderFreetype,
       exercising DrawImage-style glyph outline tracing as well. --- */
    DrawInfo *annotate = CloneDrawInfo(image_info, draw_info);
    if (annotate != (DrawInfo *) NULL) {
        annotate->render = MagickTrue;
        if (annotate->geometry != (char *) NULL)
            annotate->geometry = DestroyString(annotate->geometry);
        annotate->geometry = ConstantString("+4+16");
        (void) AnnotateImage(image, annotate, exception);
        annotate = DestroyDrawInfo(annotate);
    }

    draw_info = DestroyDrawInfo(draw_info);
    image = DestroyImage(image);
    image_info = DestroyImageInfo(image_info);
    exception = DestroyExceptionInfo(exception);
    unlink(tmpl);
    return 0;
}