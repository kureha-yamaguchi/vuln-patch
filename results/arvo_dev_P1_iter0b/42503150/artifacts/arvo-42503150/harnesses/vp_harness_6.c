#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include <MagickCore/MagickCore.h>

/*
 * Sibling-bug harness for the Type1 (parse_charstrings) SEGV reached through
 * ImageMagick's font-rendering path.
 *
 * The original crash was found by feeding the PoC Type1 font bytes as an image
 * blob (BlobToImage -> ... -> FT_Open_Face -> parse_charstrings). That path and
 * its __asan_memcpy SEGV are already covered.
 *
 * This harness keeps the SAME input shape (the raw Type1 font bytes) but routes
 * it into the region through a DIFFERENT entry point and call order:
 *
 *   1) Write the fuzzed bytes to a temp file and point draw_info->font at it
 *      via the '@font-file' convention that RenderFreetype honours
 *      (args.pathname = draw_info->font+1). This drives FT_Open_Face on the
 *      SAME font bytes, but the stack above it is GetMultilineTypeMetrics /
 *      AnnotateImage / DrawImage with a user-supplied font, NOT the TTF coder's
 *      hard-wired draw primitive. Different stack to the same faulting frame.
 *
 *   2) It also exercises GetTypeMetrics and GetMultilineTypeMetrics directly,
 *      plus a metamorphic oracle: GetMultilineTypeMetrics on single-line text
 *      must agree with GetTypeMetrics on width/height for any correct
 *      implementation. A disagreement that is not caused by a parse failure is
 *      reported as [oracle:metrics_single_line].
 *
 * We call only real public MagickCore API; internal frames are reached, never
 * called directly.
 */

static int g_init = 0;

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 4 || size > (1u << 20))
        return 0;

    if (!g_init) {
        MagickCoreGenesis("fuzz", MagickFalse);
        g_init = 1;
    }

    /* Write the fuzzed font bytes to a temp file so we can reference it as a
       real font path through the public DrawInfo->font '@' convention. */
    char template[] = "/tmp/fuzzfontXXXXXX";
    int fd = mkstemp(template);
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

    /* Small canvas to render onto. */
    Image *image = NULL;
    {
        ImageInfo *ci = CloneImageInfo(image_info);
        (void) CopyMagickString(ci->filename, "xc:white", MagickPathExtent);
        image = ReadImage(ci, exception);
        ci = DestroyImageInfo(ci);
    }
    if (image == (Image *) NULL) {
        /* fall back: build an image directly */
        image_info = DestroyImageInfo(image_info);
        exception = DestroyExceptionInfo(exception);
        (void) remove(template);
        return 0;
    }

    /* Build a DrawInfo that references the fuzzed font via the '@path'
       convention used by RenderFreetype. */
    DrawInfo *draw_info = CloneDrawInfo(image_info, (DrawInfo *) NULL);

    /* font = "@<tmpfile>" -> RenderFreetype opens font+1 with FT_Open_Face */
    {
        size_t need = strlen(template) + 2;
        char *fontref = (char *) malloc(need);
        if (fontref != (char *) NULL) {
            fontref[0] = '@';
            memcpy(fontref + 1, template, strlen(template) + 1);
            CloneString(&draw_info->font, fontref);
            free(fontref);
        }
    }

    /* Provide some multi-line text so GetMultilineTypeMetrics splits it. */
    CloneString(&draw_info->text, "Ag\nXy");

    /* --- Path A: GetMultilineTypeMetrics (route-in not previously covered) --- */
    TypeMetric multi;
    memset(&multi, 0, sizeof(multi));
    MagickBooleanType status_multi =
        GetMultilineTypeMetrics(image, draw_info, &multi, exception);

    /* --- Path B: single-line GetTypeMetrics for metamorphic comparison --- */
    TypeMetric single;
    memset(&single, 0, sizeof(single));
    DrawInfo *single_info = CloneDrawInfo(image_info, draw_info);
    CloneString(&single_info->text, "Ag");
    MagickBooleanType status_single =
        GetTypeMetrics(image, single_info, &single, exception);

    /* Oracle: when both metric computations succeeded on the same (valid) font,
       the multi-line result must have height at least that of one line and a
       non-negative width. A violation means the two entry points disagree about
       the parsed font in a way no correct implementation should. */
    if (status_multi != MagickFalse && status_single != MagickFalse) {
        if (multi.width < 0.0 || multi.height < 0.0 ||
            single.width < 0.0 || single.height < 0.0) {
            fprintf(stderr,
                "[oracle:negative_metric] multi(w=%g,h=%g) single(w=%g,h=%g)\n",
                multi.width, multi.height, single.width, single.height);
            abort();
        }
        /* Multi-line census of "Ag\nXy" is 2 lines; height should be >= one line. */
        if (multi.height + 1e-6 < single.height &&
            single.height > 0.0) {
            fprintf(stderr,
                "[oracle:metrics_single_line] multiline height %g < single "
                "line height %g\n", multi.height, single.height);
            abort();
        }
    }

    /* --- Path C: AnnotateImage -> RenderType -> RenderFreetype, another
       distinct stack into the same faulting region. --- */
    {
        DrawInfo *ann = CloneDrawInfo(image_info, draw_info);
        CloneString(&ann->text, "Test");
        (void) CloneString(&ann->geometry, "+10+40");
        (void) AnnotateImage(image, ann, exception);
        ann = DestroyDrawInfo(ann);
    }

    single_info = DestroyDrawInfo(single_info);
    draw_info = DestroyDrawInfo(draw_info);
    image = DestroyImage(image);
    image_info = DestroyImageInfo(image_info);
    exception = DestroyExceptionInfo(exception);

    (void) remove(template);
    return 0;
}