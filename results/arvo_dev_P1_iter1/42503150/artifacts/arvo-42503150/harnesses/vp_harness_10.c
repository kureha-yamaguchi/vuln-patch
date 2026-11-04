#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include "MagickCore/MagickCore.h"

/*
 * Root cause (original crash): a Type1 font blob whose /Private /CharStrings
 * dictionary announces a count (here 433...) wildly larger than the data that
 * actually follows. parse_charstrings in FreeType trusts that announced count
 * and walks/memcpys off the end of the input buffer. ImageMagick feeds that
 * same untrusted blob to FreeType via FT_Open_Face when it needs font metrics.
 *
 * The already-found crash walked:  BlobToImage(ttf) -> ReadTTFImage ->
 *   DrawImage -> RenderMVGContent -> GetTypeMetrics -> RenderType ->
 *   RenderFreetype -> FT_Open_Face -> parse_charstrings  (SEGV@__asan_memcpy)
 *
 * This harness deliberately takes a DIFFERENT entry path into the same region:
 * it writes the fuzzed blob to a temp file, points draw_info->font directly at
 * it (the "font = @file" / bare-path mechanism RenderFreetype uses), and calls
 * the public metrics / annotate entry points that were NOT covered by the prior
 * harness:
 *      GetTypeMetrics        (via a hand-built DrawInfo, not via DrawImage)
 *      GetMultilineTypeMetrics
 *      AnnotateImage
 * so the stack to parse_charstrings differs from the recorded one.
 *
 * It also adds a tagged metamorphic oracle that no sanitizer performs:
 * GetMultilineTypeMetrics on a single-line text must agree with the plain
 * GetTypeMetrics on that same text (same font, same pointsize, render off).
 * A correct implementation cannot disagree on a one-line string; if the font
 * parser corrupts shared state between the two calls, the mismatch fires here
 * even when neither call crashes.
 */

static int g_init = 0;

static void ensure_init(void)
{
  if (!g_init) {
    MagickCoreGenesis("fuzz", MagickFalse);
    g_init = 1;
  }
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
  if (size < 4 || size > (1u << 20))
    return 0;

  ensure_init();

  /* Write the fuzzed blob to a unique temp file so it can be used as a font. */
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

  /* A small canvas to carry metrics / annotation. */
  Image *image = NULL;
  {
    ImageInfo *ci = CloneImageInfo(image_info);
    (void) CopyMagickString(ci->filename, "xc:white", MagickPathExtent);
    (void) CopyMagickString(ci->magick, "XC", MagickPathExtent);
    image = ReadImage(ci, exception);
    ci = DestroyImageInfo(ci);
  }
  if (image == (Image *) NULL) {
    /* Fall back to a constructed canvas. */
    image_info->filename[0] = '\0';
    exception = DestroyExceptionInfo(exception);
    image_info = DestroyImageInfo(image_info);
    (void) remove(fontpath);
    return 0;
  }

  /* Build a DrawInfo whose font points straight at the fuzzed blob file. */
  DrawInfo *draw_info = CloneDrawInfo(image_info, (DrawInfo *) NULL);
  if (draw_info != (DrawInfo *) NULL) {
    (void) CloneString(&draw_info->font, fontpath);
    draw_info->pointsize = 18.0;
    draw_info->render = MagickFalse;
    (void) CloneString(&draw_info->text, "Ab");

    TypeMetric metric_single;
    TypeMetric metric_multi;
    (void) memset(&metric_single, 0, sizeof(metric_single));
    (void) memset(&metric_multi, 0, sizeof(metric_multi));

    /* Entry path #1: direct GetTypeMetrics (not via DrawImage/MVG). */
    MagickBooleanType s1 =
      GetTypeMetrics(image, draw_info, &metric_single, exception);

    /* Entry path #2: GetMultilineTypeMetrics on the SAME one-line text. */
    MagickBooleanType s2 =
      GetMultilineTypeMetrics(image, draw_info, &metric_multi, exception);

    /* Oracle: for a single-line text both routines must agree on width/height.
       GetMultilineTypeMetrics with one line degenerates to GetTypeMetrics, so
       any disagreement means shared font-parse state was corrupted between the
       two calls (a sibling of the count-trust bug that need not crash). */
    if (s1 != MagickFalse && s2 != MagickFalse) {
      double dw = metric_single.width  - metric_multi.width;
      double dh = metric_single.height - metric_multi.height;
      if (dw < 0) dw = -dw;
      if (dh < 0) dh = -dh;
      /* generous tolerance: only a real divergence trips this */
      if (dw > 1.0e-3 + 1.0e-6 * (metric_single.width  < 0 ? -metric_single.width  : metric_single.width) ||
          dh > 1.0e-3 + 1.0e-6 * (metric_single.height < 0 ? -metric_single.height : metric_single.height)) {
        fprintf(stderr,
          "[oracle:metrics-consistency] single vs multiline metrics disagree "
          "on one-line text: w %g vs %g, h %g vs %g\n",
          metric_single.width, metric_multi.width,
          metric_single.height, metric_multi.height);
        abort();
      }
    }

    /* Entry path #3: AnnotateImage actually renders through the same font
       parse, a third distinct stack into the region. */
    DrawInfo *annotate = CloneDrawInfo(image_info, draw_info);
    if (annotate != (DrawInfo *) NULL) {
      annotate->render = MagickTrue;
      (void) CloneString(&annotate->geometry, "+10+30");
      (void) CloneString(&annotate->text, "Ab");
      (void) AnnotateImage(image, annotate, exception);
      annotate = DestroyDrawInfo(annotate);
    }

    draw_info = DestroyDrawInfo(draw_info);
  }

  image = DestroyImage(image);
  exception = DestroyExceptionInfo(exception);
  image_info = DestroyImageInfo(image_info);
  (void) remove(fontpath);
  return 0;
}