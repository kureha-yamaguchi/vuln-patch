#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include <MagickCore/MagickCore.h>

/*
 * Root cause under study: the Type1 font parser (parse_charstrings /
 * t1_load_keyword) trusts an attacker-controlled count field (e.g. the
 * "/CharStrings N" dict entry) and sizes / indexes memory from it without
 * validating it against the amount of data actually present. The recorded PoC
 * drives this via GetTypeMetrics -> RenderType -> RenderFreetype ->
 * FT_Open_Face, i.e. a *metrics* query that never rasterizes.
 *
 * This set already walked GetTypeMetrics (the metrics-only path). To add
 * evidence about whether the fix generalizes, we route the SAME input shape
 * (a Type1/PostScript font blob fed as draw_info->font via an '@'-prefixed
 * path) through DIFFERENT public entry points in the touched call graph:
 *
 *   - GetMultilineTypeMetrics  (annotate.c:753)  -> RenderType -> FT_Open_Face
 *   - AnnotateImage            (annotate.c:223)  -> actually RENDERS glyphs,
 *                               a different innermost frame than metrics-only
 *
 * Both reach T1_Open_Face/parse_charstrings along stacks the metrics-only
 * harness never produces. AnnotateImage in particular runs the glyph outline
 * tracing path (TraceMoveTo/TraceCubicBezier) after the parser populates the
 * face, so a count/bounds confusion survives into a different consumer.
 *
 * Plus a metamorphic oracle: GetTypeMetrics and GetMultilineTypeMetrics must
 * agree on a single-line string (a correct multiline metric of a 1-line text
 * degenerates to the single-line metric). A fix that silently truncates or
 * mis-sizes the parsed font could make these disagree without crashing.
 */

static char *write_font_blob(const uint8_t *data, size_t size)
{
    /* Materialize the fuzzed bytes as a temporary font file so the font can
       be referenced by path (draw_info->font = "@<path>"). We do NOT re-encode
       the bytes: the PoC bytes land verbatim in the file. */
    char tmpl[] = "/tmp/t1fuzz_XXXXXX";
    int fd = mkstemp(tmpl);
    if (fd < 0)
        return NULL;
    size_t off = 0;
    while (off < size) {
        ssize_t w = write(fd, data + off, size - off);
        if (w <= 0) {
            close(fd);
            unlink(tmpl);
            return NULL;
        }
        off += (size_t) w;
    }
    close(fd);
    return strdup(tmpl);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    static int inited = 0;
    if (!inited) {
        MagickCoreGenesis("fuzz", MagickFalse);
        inited = 1;
    }

    if (size < 4 || size > (1u << 20))
        return 0;

    char *fontpath = write_font_blob(data, size);
    if (fontpath == NULL)
        return 0;

    ExceptionInfo *exception = AcquireExceptionInfo();
    ImageInfo *image_info = AcquireImageInfo();

    /* A small canvas to annotate onto. */
    Image *image = AcquireImage(image_info, exception);
    if (image != (Image *) NULL) {
        image->columns = 64;
        image->rows = 32;
        (void) SetImageExtent(image, image->columns, image->rows, exception);
    }

    if (image != (Image *) NULL) {
        /* Build an '@'-prefixed font reference so RenderFreetype opens our
           blob as a font file via FT_Open_Face -> T1_Face_Init -> parse_dict. */
        size_t plen = strlen(fontpath) + 2;
        char *fontref = (char *) malloc(plen);
        if (fontref != NULL) {
            snprintf(fontref, plen, "@%s", fontpath);

            DrawInfo *draw_info = CloneDrawInfo(image_info, (DrawInfo *) NULL);
            if (draw_info != (DrawInfo *) NULL) {
                (void) CloneString(&draw_info->font, fontref);
                (void) CloneString(&draw_info->text, "Agb 42");
                draw_info->pointsize = 12.0;

                TypeMetric single, multi;
                memset(&single, 0, sizeof(single));
                memset(&multi, 0, sizeof(multi));

                /* Path A: single-line metrics (anchor region, but note we
                   reach it with a real on-disk font file rather than the
                   BlobToImage/TTF coder route the original harness used). */
                MagickBooleanType sA =
                    GetTypeMetrics(image, draw_info, &single, exception);

                /* Path B: multiline metrics -- a DIFFERENT public entry into
                   RenderType/FT_Open_Face/parse_charstrings. */
                MagickBooleanType sB =
                    GetMultilineTypeMetrics(image, draw_info, &multi, exception);

                /* Metamorphic oracle: for a single-line text the multiline
                   metric width must not be smaller than the single-line one;
                   a correct implementation computes the multiline bound as the
                   max over lines, and with one line they coincide. If the font
                   parser mis-sized its tables and silently returned degenerate
                   (yet finite, non-crashing) metrics, the two queries can
                   disagree in a way no sanitizer flags. Only check when both
                   calls succeeded and produced finite, positive numbers. */
                if (sA != MagickFalse && sB != MagickFalse) {
                    double ws = single.width, wm = multi.width;
                    if (ws == ws && wm == wm /* not NaN */ &&
                        ws > 0.0 && wm > 0.0) {
                        /* multiline width of a one-liner must be >= single
                           line width (allowing a tiny epsilon). */
                        if (wm + 1e-6 < ws) {
                            fprintf(stderr,
                                "[oracle:t1-metrics-mismatch] single=%g "
                                "multiline=%g for identical 1-line text\n",
                                ws, wm);
                            abort();
                        }
                    }
                }

                /* Path C: actually RENDER the glyphs. This runs the outline
                   tracing consumers (TraceMoveTo/TraceCubicBezier) after
                   parse_charstrings populated the face -- a distinct innermost
                   frame from the metrics-only path. */
                draw_info->render = MagickTrue;
                (void) CloneString(&draw_info->geometry, "+4+16");
                (void) AnnotateImage(image, draw_info, exception);

                (void) DestroyDrawInfo(draw_info);
            }
            free(fontref);
        }
    }

    if (image != (Image *) NULL)
        (void) DestroyImage(image);
    (void) DestroyImageInfo(image_info);
    (void) DestroyExceptionInfo(exception);

    unlink(fontpath);
    free(fontpath);
    return 0;
}