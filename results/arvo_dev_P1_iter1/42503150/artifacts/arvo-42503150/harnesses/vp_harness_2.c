#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include <MagickCore/MagickCore.h>

/* Persistent, one-time Magick init. */
static int g_inited = 0;

static void ensure_init(void)
{
    if (!g_inited) {
        MagickCoreGenesis("fuzz", MagickFalse);
        g_inited = 1;
    }
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size == 0 || size > (1u << 20))
        return 0;

    ensure_init();

    /*
     * The PoC is a raw Type1 font blob (%!PS-AdobeFont ...). The crash path
     * loads it as a font through FT_Open_Face -> T1_Face_Init ->
     * parse_charstrings. To reach that we must present the bytes to ImageMagick
     * as draw_info->font, which RenderFreetype opens with FT_Open_Face.
     *
     * We write the fuzzed bytes verbatim (no re-encoding, no length prefix) to
     * a temp file so the font-open path consumes exactly the PoC.
     */
    char tmpl[] = "/tmp/fuzzfontXXXXXX";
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

    ExceptionInfo *exception = AcquireExceptionInfo();

    /* A small canvas image to annotate / measure against. */
    ImageInfo *image_info = AcquireImageInfo();
    Image *image = NULL;

    {
        /* Create a tiny blank image directly rather than reading a blob,
           so we drive the font path, not the image decode path. */
        image = AcquireImage(image_info, exception);
        if (image != (Image *) NULL) {
            image->columns = 64;
            image->rows = 32;
            (void) SetImageExtent(image, image->columns, image->rows, exception);
            (void) SetImageBackgroundColor(image, exception);
        }
    }

    if (image == (Image *) NULL) {
        (void) RelinquishUniqueFileResource(tmpl);
        image_info = DestroyImageInfo(image_info);
        exception = DestroyExceptionInfo(exception);
        return 0;
    }

    /*
     * Build a DrawInfo whose font points at our fuzzed Type1 blob.
     * RenderFreetype prepends nothing for a bare path, so FT_Open_Face()
     * will try to parse the file as a font: the crash path.
     */
    DrawInfo *draw_info = CloneDrawInfo(image_info, (DrawInfo *) NULL);
    if (draw_info == (DrawInfo *) NULL) {
        (void) RelinquishUniqueFileResource(tmpl);
        image = DestroyImage(image);
        image_info = DestroyImageInfo(image_info);
        exception = DestroyExceptionInfo(exception);
        return 0;
    }

    (void) CloneString(&draw_info->font, tmpl);
    (void) CloneString(&draw_info->text, "Ag09 .,;:!?");
    draw_info->pointsize = 12.0;

    /*
     * EXPLORE BEFORE ANCHOR:
     * Drive the uncovered multiline-metrics route-in first. This path calls
     * GetTypeMetrics internally via a different entry (GetMultilineTypeMetrics),
     * exercising annotate.c:753 which no earlier harness reached.
     */
    {
        TypeMetric metrics;
        memset(&metrics, 0, sizeof(metrics));

        MagickBooleanType ok_multi =
            GetMultilineTypeMetrics(image, draw_info, &metrics, exception);

        /*
         * ORACLE: a successful metrics computation must yield non-negative,
         * finite width/height. GetMultilineTypeMetrics/GetTypeMetrics zero the
         * struct up front; any correct implementation that reports success
         * cannot leave width or height negative. A fix that merely suppressed
         * the SEGV but returned garbage metrics would be caught here.
         */
        if (ok_multi != MagickFalse) {
            if (metrics.width < 0.0 || metrics.height < 0.0) {
                fprintf(stderr,
                    "[oracle:metrics-sign] multiline metrics succeeded but "
                    "width=%g height=%g\n", metrics.width, metrics.height);
                abort();
            }
            /* NaN check: a correct metric is a real number. */
            if (metrics.width != metrics.width ||
                metrics.height != metrics.height) {
                fprintf(stderr,
                    "[oracle:metrics-nan] multiline metrics succeeded but "
                    "produced NaN (w=%g h=%g)\n",
                    metrics.width, metrics.height);
                abort();
            }
        }
    }

    /*
     * Second route-in: single-line GetTypeMetrics with a cloned draw_info.
     * Idempotence-style oracle: calling metrics twice on identical state must
     * yield identical width/height. A stateful corruption introduced during
     * font load (the root cause region) can surface as a mismatch.
     */
    {
        DrawInfo *d2 = CloneDrawInfo(image_info, draw_info);
        if (d2 != (DrawInfo *) NULL) {
            TypeMetric m1, m2;
            memset(&m1, 0, sizeof(m1));
            memset(&m2, 0, sizeof(m2));

            MagickBooleanType a = GetTypeMetrics(image, draw_info, &m1, exception);
            MagickBooleanType b = GetTypeMetrics(image, d2, &m2, exception);

            if (a != MagickFalse && b != MagickFalse) {
                if (m1.width != m2.width || m1.height != m2.height) {
                    fprintf(stderr,
                        "[oracle:metrics-determinism] identical inputs gave "
                        "different metrics: (%g,%g) vs (%g,%g)\n",
                        m1.width, m1.height, m2.width, m2.height);
                    abort();
                }
            }
            d2 = DestroyDrawInfo(d2);
        }
    }

    /*
     * ANCHOR: the full annotation render path. AnnotateImage -> RenderType ->
     * RenderFreetype -> FT_Open_Face -> T1_Face_Init -> parse_charstrings.
     * This is the deepest drive of the fuzzed Type1 blob, exercising
     * AnnotateImage (annotate.c:223), a route-in no earlier harness used.
     */
    {
        DrawInfo *d3 = CloneDrawInfo(image_info, draw_info);
        if (d3 != (DrawInfo *) NULL) {
            (void) CloneString(&d3->geometry, "+4+16");
            (void) AnnotateImage(image, d3, exception);
            d3 = DestroyDrawInfo(d3);
        }
    }

    /* Teardown. */
    draw_info = DestroyDrawInfo(draw_info);
    image = DestroyImage(image);
    image_info = DestroyImageInfo(image_info);
    exception = DestroyExceptionInfo(exception);
    (void) RelinquishUniqueFileResource(tmpl);

    return 0;
}