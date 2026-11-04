#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

/*
 * Sibling-bug harness for the Type1 CharStrings parse SEGV
 * (parse_charstrings -> t1_load_keyword -> parse_dict -> T1_Open_Face,
 *  reached from ImageMagick RenderFreetype -> FT_Open_Face on a font the
 *  caller feeds in as draw_info->font).
 *
 * ROOT CAUSE (as observed): the Type1 loader trusts a count/length value
 * taken straight out of the font program (e.g. "/CharStrings 2" vs the
 * "... 4333" seen in the PoC) and uses it to size / drive a memcpy without
 * validating it against the amount of data actually present. parse_charstrings
 * walks the dictionary assuming the declared element count matches reality.
 *
 * The ALREADY-FOUND path reaches this through GetTypeMetrics() called from
 * RenderMVGContent while decoding an image blob. To add NEW evidence we drive
 * the SAME font bytes into FreeType through a DIFFERENT ImageMagick entry
 * point and call sequence:
 *
 *   1. Write the fuzz bytes to a temp file and point draw_info->font at it
 *      (the '@'-less direct font path), then invoke the annotation/metrics
 *      APIs that are NOT on the already-walked stack:
 *        - GetMultilineTypeMetrics()   (route-in, uncovered)
 *        - AnnotateImage()             (route-in, uncovered)
 *      Both funnel into RenderType -> RenderFreetype -> FT_Open_Face ->
 *      ... -> parse_charstrings, giving a distinct stack to any fault.
 *
 *   2. Oracle: GetTypeMetrics and GetMultilineTypeMetrics must agree about
 *      font-loadability for single-line text. If one reports success and the
 *      other failure on identical draw state, that is a loader-state
 *      inconsistency no sanitizer flags.
 *
 * We use the real public MagickCore API only; we never re-implement it.
 */

#include "MagickCore/MagickCore.h"

static int g_init = 0;

static char *write_font_tmp(const uint8_t *data, size_t size)
{
    char *path = (char *) malloc(64);
    if (path == NULL)
        return NULL;
    snprintf(path, 64, "/tmp/t1font_%d.pfa", (int) (size & 0xffff));
    FILE *f = fopen(path, "wb");
    if (f == NULL) {
        free(path);
        return NULL;
    }
    if (size != 0)
        fwrite(data, 1, size, f);
    fclose(f);
    return path;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 4 || size > (1u << 20))
        return 0;

    if (!g_init) {
        MagickCoreGenesis("fuzz", MagickFalse);
        g_init = 1;
    }

    char *font_path = write_font_tmp(data, size);
    if (font_path == NULL)
        return 0;

    ExceptionInfo *exception = AcquireExceptionInfo();
    ImageInfo *image_info = AcquireImageInfo();

    /* A small canvas to render onto. */
    Image *image = AcquireImage(image_info, exception);
    if (image == (Image *) NULL) {
        image_info = DestroyImageInfo(image_info);
        exception = DestroyExceptionInfo(exception);
        remove(font_path);
        free(font_path);
        return 0;
    }
    image->columns = 64;
    image->rows = 32;
    if (SetImageExtent(image, image->columns, image->rows, exception) == MagickFalse) {
        image = DestroyImage(image);
        image_info = DestroyImageInfo(image_info);
        exception = DestroyExceptionInfo(exception);
        remove(font_path);
        free(font_path);
        return 0;
    }

    /* Build draw state pointing the font loader at our fuzzed Type1 program. */
    DrawInfo *draw_info = CloneDrawInfo(image_info, (DrawInfo *) NULL);
    if (draw_info == (DrawInfo *) NULL) {
        image = DestroyImage(image);
        image_info = DestroyImageInfo(image_info);
        exception = DestroyExceptionInfo(exception);
        remove(font_path);
        free(font_path);
        return 0;
    }

    if (draw_info->font != (char *) NULL)
        draw_info->font = DestroyString(draw_info->font);
    draw_info->font = ConstantString(font_path);

    if (draw_info->text != (char *) NULL)
        draw_info->text = DestroyString(draw_info->text);
    /* Multi-line text so GetMultilineTypeMetrics really does several passes. */
    draw_info->text = ConstantString("Ag\nBh\nCi");

    draw_info->pointsize = 12.0;

    /*
     * Entry path A (distinct from the already-walked GetTypeMetrics/RenderMVG
     * stack): multi-line metrics. This runs RenderType -> RenderFreetype ->
     * FT_Open_Face per line, so the font program is parsed through
     * parse_charstrings along a stack that differs from the recorded crash.
     */
    TypeMetric multi_metrics;
    memset(&multi_metrics, 0, sizeof(multi_metrics));
    MagickBooleanType multi_ok =
        GetMultilineTypeMetrics(image, draw_info, &multi_metrics, exception);

    /*
     * Entry path B: single-line metrics on the same draw state via the other
     * public metrics API. Reset text to a single line to make the two calls
     * comparable for the oracle.
     */
    DrawInfo *single_info = CloneDrawInfo(image_info, draw_info);
    if (single_info != (DrawInfo *) NULL) {
        if (single_info->text != (char *) NULL)
            single_info->text = DestroyString(single_info->text);
        single_info->text = ConstantString("Ag");

        TypeMetric single_metrics;
        memset(&single_metrics, 0, sizeof(single_metrics));
        MagickBooleanType single_ok =
            GetTypeMetrics(image, single_info, &single_metrics, exception);

        /*
         * Oracle: GetMultilineTypeMetrics is defined in terms of repeated
         * single-line metric computations over the same font. If the single
         * line "Ag" loads successfully through GetTypeMetrics but the
         * multi-line variant (whose first line is also "Ag") reports failure
         * — or vice versa — then the font-loader reached inconsistent
         * verdicts about the SAME font program depending only on the call
         * path. That is exactly the kind of loader-state divergence a partial
         * fix (one that only guards one caller) would leave behind, and no
         * sanitizer checks it.
         */
        if (multi_ok != single_ok) {
            fprintf(stderr,
                "[oracle:metrics-path-disagree] GetMultilineTypeMetrics=%d "
                "GetTypeMetrics=%d on identical font/first-line\n",
                (int) multi_ok, (int) single_ok);
            abort();
        }

        single_info = DestroyDrawInfo(single_info);
    }

    /*
     * Entry path C: actually annotate the image, driving DrawImage ->
     * RenderType -> RenderFreetype with the fuzzed font. Different innermost
     * context again (rendering rather than measuring).
     */
    if (draw_info->text != (char *) NULL)
        draw_info->text = DestroyString(draw_info->text);
    draw_info->text = ConstantString("Ag");
    draw_info->geometry = ConstantString("+2+10");
    (void) AnnotateImage(image, draw_info, exception);

    draw_info = DestroyDrawInfo(draw_info);
    image = DestroyImage(image);
    image_info = DestroyImageInfo(image_info);
    exception = DestroyExceptionInfo(exception);

    remove(font_path);
    free(font_path);
    return 0;
}