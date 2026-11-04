#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include "MagickCore/MagickCore.h"

/*
 * Sibling-bug harness for the Type1 CharStrings parse_charstrings SEGV.
 *
 * Root cause: a Type1 font with a bogus /Private/CharStrings count makes
 * FreeType's parse_charstrings() walk/copy past the parsed token buffer.
 * ImageMagick reaches it whenever it hands a font file to FreeType through
 * FT_Open_Face while rendering/measuring text.
 *
 * The already-walked path is: BlobToImage -> ReadTTFImage -> DrawImage ->
 * ... -> GetTypeMetrics -> RenderFreetype -> FT_Open_Face. That path drives
 * the fuzzed bytes in as an *image* blob (the TTF coder reads a type file by
 * name, not the blob content), so it only trips when the installed font is the
 * culprit.
 *
 * This harness instead drives the SAME fuzzed bytes DIRECTLY as the font:
 * it writes them to a temp file, points a DrawInfo->font at that file, and
 * calls GetTypeMetrics / GetMultilineTypeMetrics / AnnotateImage. These are
 * different public entry points into the RenderType/RenderFreetype region,
 * producing a different call stack into parse_charstrings than the TTF-coder
 * path, and exercising GetMultilineTypeMetrics + AnnotateImage which the
 * existing set never touched.
 *
 * Added oracle [oracle:metrics-consistency]: for a font that parses OK,
 * GetMultilineTypeMetrics over a single-line text must not report a smaller
 * bounding width than GetTypeMetrics for the same text, and TypeMetric fields
 * must be finite. A fix that papers over the parse bug but leaves the metrics
 * structure partially initialised would be caught here where no sanitizer
 * fires.
 */

static int g_init = 0;

static void ensure_init(void)
{
  if (!g_init) {
    MagickCoreGenesis("fuzz", MagickFalse);
    g_init = 1;
  }
}

static int finite_metric(double v)
{
  /* NaN != NaN; also reject absurd magnitudes. */
  if (v != v) return 0;
  if (v > 1e300 || v < -1e300) return 0;
  return 1;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
  if (size < 4 || size > (1u << 20))
    return 0;

  ensure_init();

  /* Write the fuzzed bytes verbatim to a temp file to be used as the font.
     Same bytes-to-API mapping as the PoC: the font file *is* the raw input. */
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

  /* A small canvas image to measure/annotate against. */
  ImageInfo *image_info = AcquireImageInfo();
  Image *image = AcquireImage(image_info, exception);
  if (image == (Image *) NULL) {
    image_info = DestroyImageInfo(image_info);
    exception = DestroyExceptionInfo(exception);
    (void) remove(fontpath);
    return 0;
  }
  image->columns = 64;
  image->rows = 64;
  (void) SetImageExtent(image, image->columns, image->rows, exception);

  /* Build a DrawInfo whose font points at our fuzzed file. This drives
     RenderType -> RenderFreetype -> FT_Open_Face on the raw bytes. */
  DrawInfo *draw_info = CloneDrawInfo(image_info, (DrawInfo *) NULL);
  if (draw_info == (DrawInfo *) NULL) {
    image = DestroyImage(image);
    image_info = DestroyImageInfo(image_info);
    exception = DestroyExceptionInfo(exception);
    (void) remove(fontpath);
    return 0;
  }

  if (draw_info->font != (char *) NULL)
    draw_info->font = DestroyString(draw_info->font);
  draw_info->font = ConstantString(fontpath);

  if (draw_info->text != (char *) NULL)
    draw_info->text = DestroyString(draw_info->text);
  draw_info->text = ConstantString("Sibling");

  draw_info->pointsize = 12.0;

  /* Entry point A: GetTypeMetrics (single line). */
  TypeMetric m_single;
  memset(&m_single, 0, sizeof(m_single));
  MagickBooleanType ok_single =
      GetTypeMetrics(image, draw_info, &m_single, exception);

  /* Entry point B: GetMultilineTypeMetrics (different route into RenderType).
     Use the same single-line text so the two are comparable. */
  TypeMetric m_multi;
  memset(&m_multi, 0, sizeof(m_multi));
  MagickBooleanType ok_multi =
      GetMultilineTypeMetrics(image, draw_info, &m_multi, exception);

  /* Oracle: when both calls succeed on the same text, their reported metrics
     must agree in a basic way and be finite. Multiline over one line cannot
     be narrower than the single-line width. */
  if (ok_single != MagickFalse && ok_multi != MagickFalse) {
    if (!finite_metric(m_single.width) || !finite_metric(m_single.height) ||
        !finite_metric(m_single.ascent) || !finite_metric(m_single.descent) ||
        !finite_metric(m_multi.width) || !finite_metric(m_multi.height)) {
      fprintf(stderr,
          "[oracle:metrics-consistency] non-finite TypeMetric field "
          "(single w=%g h=%g a=%g d=%g; multi w=%g h=%g)\n",
          m_single.width, m_single.height, m_single.ascent, m_single.descent,
          m_multi.width, m_multi.height);
      abort();
    }
    /* Multiline width for a single line should be >= single-line width
       (allow a small epsilon for sub-pixel rounding). */
    if (m_multi.width + 1.0 < m_single.width) {
      fprintf(stderr,
          "[oracle:metrics-consistency] multiline width %g < single-line "
          "width %g for identical one-line text\n",
          m_multi.width, m_single.width);
      abort();
    }
  }

  /* Entry point C: AnnotateImage actually renders glyphs (DrawImage path into
     RenderFreetype), a distinct call sequence from the metrics-only paths. */
  DrawInfo *annotate_info = CloneDrawInfo(image_info, draw_info);
  if (annotate_info != (DrawInfo *) NULL) {
    if (annotate_info->geometry != (char *) NULL)
      annotate_info->geometry = DestroyString(annotate_info->geometry);
    annotate_info->geometry = ConstantString("+8+20");
    (void) AnnotateImage(image, annotate_info, exception);
    annotate_info = DestroyDrawInfo(annotate_info);
  }

  draw_info = DestroyDrawInfo(draw_info);
  image = DestroyImage(image);
  image_info = DestroyImageInfo(image_info);
  exception = DestroyExceptionInfo(exception);
  (void) remove(fontpath);

  return 0;
}