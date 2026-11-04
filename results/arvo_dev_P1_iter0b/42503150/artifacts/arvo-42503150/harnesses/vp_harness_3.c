#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include <MagickCore/MagickCore.h>

/*
 * Root cause under analysis: Type1 font parsing in FreeType's
 * parse_charstrings (src/type1/t1load.c) SEGVs on a malformed
 * CharStrings count/dict, reached through ImageMagick's font renderer
 * (RenderFreetype -> FT_Open_Face -> T1_Face_Init -> parse_dict ->
 *  t1_load_keyword -> parse_charstrings).
 *
 * The already-covered path reaches it via GetTypeMetrics/DrawImage from
 * the TTF coder. Here we drive the SAME malformed Type1 bytes into the
 * SAME parser through DIFFERENT public entry points:
 *   - draw_info->font points at the fuzzed font file ("@<path>")
 *   - AnnotateImage()            (annotate.c:223)
 *   - GetMultilineTypeMetrics()  (annotate.c:753)
 * Each calls RenderType->RenderFreetype->FT_Open_Face on our font,
 * producing a distinct stack to the same (or a sibling) fault.
 */

static int g_init = 0;

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 8)
        return 0;
    if (size > (1u << 20))
        return 0;

    if (!g_init) {
        MagickCoreGenesis("fuzz", MagickFalse);
        g_init = 1;
    }

    /* Write the fuzzed bytes verbatim as a font file. No re-encoding:
       the recorded PoC (a %!PS-AdobeFont Type1 program) remains a valid
       seed because it lands on disk unchanged and FreeType's Type1
       driver parses it the same way the original crash path did. */
    char fontpath[] = "/tmp/fuzz_t1_XXXXXX";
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

    /* A small canvas to annotate onto. */
    ImageInfo *image_info = AcquireImageInfo();
    Image *image = NULL;
    {
        /* Create a plain RGB canvas without touching the fuzzed data. */
        (void) CopyMagickString(image_info->filename, "xc:white", MagickPathExtent);
        image = ReadImage(image_info, exception);
    }

    if (image != (Image *) NULL) {
        /* Build a DrawInfo whose font is the fuzzed Type1 file via the
           '@<path>' convention RenderFreetype honours. */
        DrawInfo *draw_info = CloneDrawInfo(image_info, (DrawInfo *) NULL);
        if (draw_info != (DrawInfo *) NULL) {
            char fontref[MagickPathExtent];
            (void) FormatLocaleString(fontref, MagickPathExtent, "@%s", fontpath);

            if (draw_info->font != (char *) NULL)
                draw_info->font = DestroyString(draw_info->font);
            draw_info->font = ConstantString(fontref);

            if (draw_info->text != (char *) NULL)
                draw_info->text = DestroyString(draw_info->text);
            draw_info->text = ConstantString("Ag\nby\nq");

            draw_info->pointsize = 18.0;

            /* Entry point A: GetMultilineTypeMetrics (annotate.c:753).
               Reaches RenderType->RenderFreetype->FT_Open_Face on the
               fuzzed font via a path distinct from GetTypeMetrics. */
            TypeMetric metrics;
            (void) memset(&metrics, 0, sizeof(metrics));
            MagickBooleanType ok_ml =
                GetMultilineTypeMetrics(image, draw_info, &metrics, exception);

            /* Entry point B: AnnotateImage (annotate.c:223), which also
               funnels into RenderType/RenderFreetype but renders rather
               than just measures -> different downstream (DrawImage). */
            DrawInfo *annotate_info = CloneDrawInfo(image_info, draw_info);
            if (annotate_info != (DrawInfo *) NULL) {
                (void) CloneString(&annotate_info->geometry, "+10+40");
                (void) AnnotateImage(image, annotate_info, exception);
                annotate_info = DestroyDrawInfo(annotate_info);
            }

            /* Oracle: GetMultilineTypeMetrics, when it reports success,
               must deliver finite, non-negative extents. A Type1 parser
               that corrupts glyph geometry (the kind of state the
               parse_charstrings bug leaves behind) can surface here as
               bogus metrics that no sanitizer flags. Only assert when
               the library claims success, so rejected fonts don't
               produce false positives. */
            if (ok_ml != MagickFalse) {
                double w = metrics.width;
                double h = metrics.height;
                /* NaN check without math.h dependence. */
                if (w != w || h != h) {
                    fprintf(stderr,
                        "[oracle:metrics-nan] width/height NaN after "
                        "successful GetMultilineTypeMetrics\n");
                    abort();
                }
                if (w < 0.0 || h < 0.0) {
                    fprintf(stderr,
                        "[oracle:metrics-negative] negative extent "
                        "(w=%g h=%g) after successful metrics\n", w, h);
                    abort();
                }
                /* ascent should sit above the baseline, descent below;
                   a self-consistent face keeps ascent >= descent. */
                if (metrics.ascent < metrics.descent) {
                    fprintf(stderr,
                        "[oracle:metrics-order] ascent(%g) < descent(%g)\n",
                        metrics.ascent, metrics.descent);
                    abort();
                }
            }

            draw_info = DestroyDrawInfo(draw_info);
        }
        image = DestroyImage(image);
    }

    image_info = DestroyImageInfo(image_info);
    exception = DestroyExceptionInfo(exception);

    (void) unlink(fontpath);
    return 0;
}