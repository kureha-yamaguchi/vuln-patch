#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include "MagickCore/MagickCore.h"

/*
 * Sibling-bug harness for the Type1 CharStrings SEGV reached via
 * ImageMagick's font/annotation path (parse_charstrings -> ... ->
 * RenderFreetype -> GetTypeMetrics).
 *
 * The original crash was found by feeding the PoC Type1 font bytes to
 * BlobToImage/DrawImage and letting FreeType parse the font during
 * glyph metric retrieval. That path (BlobToImage, DrawImage,
 * GetTypeMetrics via RenderMVGContent) is already covered.
 *
 * ROOT CAUSE: FreeType's parse_charstrings trusts an attacker-controlled
 * CharStrings dict count (e.g. the "/CharStrings 2" count in the PoC)
 * and indexes/memcpy's accordingly against a buffer sized by a different
 * assumption. Any route that drives the SAME fuzzed font bytes into
 * FT_Open_Face/parse_charstrings along a DIFFERENT call chain probes
 * whether the fix generalises beyond the originally reported path.
 *
 * This harness routes the same input shape through
 *   GetMultilineTypeMetrics() and AnnotateImage()
 * (annotate.c route-ins that reach RenderType -> RenderFreetype ->
 * FT_Open_Face -> parse_charstrings) directly, rather than through the
 * MVG/DrawImage parser. The stack to the fault therefore differs.
 *
 * It additionally installs a metamorphic oracle: GetTypeMetrics and
 * GetMultilineTypeMetrics must agree for a single-line text (no newline).
 * A correct implementation returns identical TypeMetric for a one-line
 * string under both entry points. If they disagree we report
 * [oracle:metrics_multiline_single] — a wrong-output bug that no
 * sanitizer detects.
 */

static int metrics_eq(const TypeMetric *a, const TypeMetric *b)
{
  /* Compare the core scalar fields that must be identical for a
     single-line string under both APIs. */
  if (a->width != b->width) return 0;
  if (a->height != b->height) return 0;
  if (a->ascent != b->ascent) return 0;
  if (a->descent != b->descent) return 0;
  if (a->max_advance != b->max_advance) return 0;
  return 1;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
  if (size < 8)
    return 0;
  if (size > (1u << 20))
    return 0;

  MagickCoreGenesis((char *) NULL, MagickFalse);

  ExceptionInfo *exception = AcquireExceptionInfo();

  /*
   * Write the fuzzed bytes to a temporary file and point draw_info->font
   * at it. RenderFreetype opens draw_info->font via FT_Open_Face, so the
   * raw PoC font bytes flow unmodified into the Type1 parser. We keep the
   * same bytes-to-API mapping: the whole (data,size) buffer is the font.
   */
  char font_path[MagickPathExtent];
  font_path[0] = '\0';

  /* Create a unique temp file and dump the blob into it. */
  {
    char *p = (char *) AcquireMagickMemory(size);
    if (p == (char *) NULL)
      {
        exception = DestroyExceptionInfo(exception);
        MagickCoreTerminus();
        return 0;
      }
    memcpy(p, data, size);
    MagickBooleanType w = BlobToFile(font_path, p, size, exception);
    p = (char *) RelinquishMagickMemory(p);
    if (w == MagickFalse)
      {
        (void) RelinquishUniqueFileResource(font_path);
        exception = DestroyExceptionInfo(exception);
        MagickCoreTerminus();
        return 0;
      }
  }

  /* A small canvas on which to render / measure text. */
  ImageInfo *image_info = AcquireImageInfo();
  Image *image = AcquireImage(image_info, exception);
  if (image == (Image *) NULL)
    {
      (void) RelinquishUniqueFileResource(font_path);
      image_info = DestroyImageInfo(image_info);
      exception = DestroyExceptionInfo(exception);
      MagickCoreTerminus();
      return 0;
    }
  image->columns = 64;
  image->rows = 64;
  (void) SetImageExtent(image, image->columns, image->rows, exception);

  DrawInfo *draw_info = CloneDrawInfo(image_info, (DrawInfo *) NULL);
  if (draw_info == (DrawInfo *) NULL)
    {
      image = DestroyImage(image);
      (void) RelinquishUniqueFileResource(font_path);
      image_info = DestroyImageInfo(image_info);
      exception = DestroyExceptionInfo(exception);
      MagickCoreTerminus();
      return 0;
    }

  /* Force the FreeType Type1 renderer by pointing font at our blob file. */
  (void) CloneString(&draw_info->font, font_path);

  /* Single-line text (no embedded newline) so the single-line and
     multiline metric APIs must agree. */
  (void) CloneString(&draw_info->text, "Ag");

  /* ---- Path A: GetTypeMetrics (single-line entry) ---- */
  TypeMetric metrics_single;
  memset(&metrics_single, 0, sizeof(metrics_single));
  MagickBooleanType ok_single =
    GetTypeMetrics(image, draw_info, &metrics_single, exception);

  /* ---- Path B: GetMultilineTypeMetrics (different route into
     RenderType -> RenderFreetype -> parse_charstrings) ---- */
  TypeMetric metrics_multi;
  memset(&metrics_multi, 0, sizeof(metrics_multi));
  MagickBooleanType ok_multi =
    GetMultilineTypeMetrics(image, draw_info, &metrics_multi, exception);

  /* Metamorphic oracle: for a single-line string, both APIs must agree. */
  if (ok_single != MagickFalse && ok_multi != MagickFalse)
    {
      if (!metrics_eq(&metrics_single, &metrics_multi))
        {
          fprintf(stderr,
            "[oracle:metrics_multiline_single] single-line metrics differ "
            "between GetTypeMetrics and GetMultilineTypeMetrics "
            "(w %g/%g h %g/%g asc %g/%g desc %g/%g adv %g/%g)\n",
            metrics_single.width, metrics_multi.width,
            metrics_single.height, metrics_multi.height,
            metrics_single.ascent, metrics_multi.ascent,
            metrics_single.descent, metrics_multi.descent,
            metrics_single.max_advance, metrics_multi.max_advance);
          abort();
        }
    }

  /* ---- Path C: AnnotateImage (rendering route into RenderFreetype) ----
     Drives the same parsed font through the glyph-outline tracing path
     rather than the metrics path, so the stack to any fault differs. */
  draw_info->render = MagickTrue;
  (void) CloneString(&draw_info->geometry, "+4+32");
  (void) AnnotateImage(image, draw_info, exception);

  /* Cleanup. */
  draw_info = DestroyDrawInfo(draw_info);
  image = DestroyImage(image);
  (void) RelinquishUniqueFileResource(font_path);
  image_info = DestroyImageInfo(image_info);
  exception = DestroyExceptionInfo(exception);
  MagickCoreTerminus();
  return 0;
}