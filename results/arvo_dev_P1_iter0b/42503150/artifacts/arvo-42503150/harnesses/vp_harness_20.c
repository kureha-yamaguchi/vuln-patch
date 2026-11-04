#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <math.h>

#include <MagickCore/MagickCore.h>

/* Route the fuzzed Type1 font bytes in as draw_info->font, then drive the
 * font-loading / metrics region through AnnotateImage + GetMultilineTypeMetrics,
 * a call sequence distinct from the BlobToImage->ttf->GetTypeMetrics path that
 * the recorded PoC already exercises. The fuzzer mutates the PoC font bytes. */

static int g_initialized = 0;

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 8 || size > (1u << 20))
        return 0;

    if (!g_initialized) {
        MagickCoreGenesis("fuzz", MagickFalse);
        g_initialized = 1;
    }

    /* Write the fuzzed bytes (the Type1 font) to a real temp file so that
     * FT_Open_Face via RenderFreetype opens it through the pathname args path,
     * exactly as the crash report's frame does (args.pathname). */
    char fontpath[] = "/tmp/fuzzfontXXXXXX";
    int fd = mkstemp(fontpath);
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
    Image *image = NULL;

    /* Build a small blank canvas to annotate onto. */
    image_info->columns = 64;
    image_info->rows = 32;
    (void) CopyMagickString(image_info->filename, "xc:white", MagickPathExtent);
    /* Use a direct constructor rather than ReadImage to avoid re-walking the
     * BlobToImage decode path. */
    image = AcquireImage(image_info, exception);
    if (image != (Image *) NULL) {
        image->columns = 64;
        image->rows = 32;
        (void) SetImageExtent(image, image->columns, image->rows, exception);
        (void) SetImageBackgroundColor(image, exception);
    }

    if (image == (Image *) NULL) {
        image_info = DestroyImageInfo(image_info);
        exception = DestroyExceptionInfo(exception);
        (void) remove(fontpath);
        return 0;
    }

    DrawInfo *draw_info = CloneDrawInfo(image_info, (DrawInfo *) NULL);
    if (draw_info == (DrawInfo *) NULL) {
        image = DestroyImage(image);
        image_info = DestroyImageInfo(image_info);
        exception = DestroyExceptionInfo(exception);
        (void) remove(fontpath);
        return 0;
    }

    /* Force the Type1/FreeType loader by pointing font at our file.
     * This drives FT_Open_Face -> T1_Face_Init -> parse_dict ->
     * t1_load_keyword -> parse_charstrings on the fuzzed bytes. */
    (void) CloneString(&draw_info->font, fontpath);

    /* Short single-line text so GetTypeMetrics and GetMultilineTypeMetrics
     * must agree. */
    (void) CloneString(&draw_info->text, "Ag");

    TypeMetric metrics1, metrics2;
    memset(&metrics1, 0, sizeof(metrics1));
    memset(&metrics2, 0, sizeof(metrics2));

    MagickBooleanType s1 = GetTypeMetrics(image, draw_info, &metrics1, exception);
    MagickBooleanType s2 = GetMultilineTypeMetrics(image, draw_info, &metrics2,
        exception);

    /* Oracle: for text with no embedded newline, the single-line and
     * multiline metrics must report the same width. Any correct
     * implementation satisfies this; a mismatch indicates the font
     * loader produced inconsistent glyph metrics (e.g. from a malformed
     * CharStrings count being partially trusted). Only check when BOTH
     * calls succeeded so we never flag a rejected font. */
    if (s1 != MagickFalse && s2 != MagickFalse) {
        double w1 = metrics1.width;
        double w2 = metrics2.width;
        if (isfinite(w1) && isfinite(w2)) {
            double diff = fabs(w1 - w2);
            double scale = fabs(w1) + fabs(w2) + 1.0;
            if (diff > 0.01 * scale + 1.0) {
                fprintf(stderr,
                    "[oracle:metrics-width-mismatch] single-line width=%g "
                    "multiline width=%g for newline-free text\n", w1, w2);
                abort();
            }
        }
        /* Height must be positive and finite for a rendered single line. */
        if (isfinite(metrics2.height) && metrics2.height < 0.0) {
            fprintf(stderr,
                "[oracle:negative-height] multiline height=%g\n",
                metrics2.height);
            abort();
        }
    }

    /* Also exercise the AnnotateImage path (another consumer of the loaded
     * font), which goes RenderType -> RenderFreetype with the same fonts. */
    {
        DrawInfo *annotate = CloneDrawInfo(image_info, draw_info);
        if (annotate != (DrawInfo *) NULL) {
            (void) CloneString(&annotate->geometry, "+4+16");
            (void) AnnotateImage(image, annotate, exception);
            annotate = DestroyDrawInfo(annotate);
        }
    }

    draw_info = DestroyDrawInfo(draw_info);
    image = DestroyImage(image);
    image_info = DestroyImageInfo(image_info);
    exception = DestroyExceptionInfo(exception);

    (void) remove(fontpath);
    return 0;
}