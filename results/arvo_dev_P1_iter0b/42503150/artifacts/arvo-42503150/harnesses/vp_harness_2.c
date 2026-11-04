#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include "MagickCore/MagickCore.h"

static int g_init = 0;

static char *write_font(const uint8_t *data, size_t size)
{
  /* Carve the raw font bytes to a temp file so the font-loader (T1_Face_Init
     -> T1_Open_Face -> parse_dict -> t1_load_keyword -> parse_charstrings)
     is driven along the AnnotateImage / GetMultilineTypeMetrics routes,
     which are NOT the already-covered BlobToImage/DrawImage/GetTypeMetrics
     entries, yet exercise the same FreeType root cause. */
  char tmpl[] = "/tmp/fontXXXXXX";
  int fd = mkstemp(tmpl);
  if (fd < 0)
    return NULL;
  size_t off = 0;
  while (off < size) {
    ssize_t w = write(fd, data + off, size - off);
    if (w <= 0)
      break;
    off += (size_t) w;
  }
  close(fd);
  char *path = strdup(tmpl);
  return path;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
  if (size == 0 || size > (1u << 20))
    return 0;

  if (!g_init) {
    MagickCoreGenesis("fuzz", MagickFalse);
    g_init = 1;
  }

  char *font_path = write_font(data, size);
  if (font_path == NULL)
    return 0;

  ExceptionInfo *exception = AcquireExceptionInfo();

  /* Minimal canvas image. */
  ImageInfo *image_info = AcquireImageInfo();
  Image *image = AcquireImage(image_info, exception);
  if (image == (Image *) NULL) {
    (void) DestroyImageInfo(image_info);
    (void) DestroyExceptionInfo(exception);
    (void) RelinquishUniqueFileResource(font_path);
    free(font_path);
    return 0;
  }
  image->columns = 64;
  image->rows = 32;
  (void) SetImageExtent(image, image->columns, image->rows, exception);
  (void) SetImageBackgroundColor(image, exception);

  /* Drive the font through the DrawInfo-based text routes.  Setting
     draw_info->font to the carved Type1 font forces FT_Open_Face along the
     RenderFreetype path, parsing /CharStrings in parse_charstrings. */
  DrawInfo *draw_info = CloneDrawInfo(image_info, (DrawInfo *) NULL);
  if (draw_info == (DrawInfo *) NULL) {
    (void) DestroyImage(image);
    (void) DestroyImageInfo(image_info);
    (void) DestroyExceptionInfo(exception);
    (void) RelinquishUniqueFileResource(font_path);
    free(font_path);
    return 0;
  }

  (void) CloneString(&draw_info->font, font_path);
  /* Single-line text so the single-line and multiline metric paths must
     agree -- the basis of the metamorphic oracle below. */
  (void) CloneString(&draw_info->text, "Metrics");

  TypeMetric metrics_single, metrics_multi;
  memset(&metrics_single, 0, sizeof(metrics_single));
  memset(&metrics_multi, 0, sizeof(metrics_multi));

  /* Route 1: single-line GetTypeMetrics (crash frame, but reached here along
     a DrawInfo-with-font path distinct from the covered BlobToImage route). */
  MagickBooleanType ok_single =
    GetTypeMetrics(image, draw_info, &metrics_single, exception);

  /* Route 2: GetMultilineTypeMetrics -- an UNCOVERED route-in that also lands
     in RenderType/RenderFreetype/parse_charstrings. */
  MagickBooleanType ok_multi =
    GetMultilineTypeMetrics(image, draw_info, &metrics_multi, exception);

  /* Metamorphic oracle: for single-line text (no '\n'), the multiline metric
     routine must reduce to the single-line one.  Any correct implementation
     yields identical width/height for a one-line string.  A divergence here
     signals that the two routes parsed the font into inconsistent state --
     exactly the kind of mismatch a symptom-only fix can leave behind. */
  if (ok_single != MagickFalse && ok_multi != MagickFalse) {
    double dw = metrics_single.width - metrics_multi.width;
    double dh = metrics_single.height - metrics_multi.height;
    if (dw < 0) dw = -dw;
    if (dh < 0) dh = -dh;
    /* Generous tolerance; only flag gross disagreement. */
    if (dw > 1.0 || dh > 1.0) {
      fprintf(stderr,
        "[oracle:metric-route-mismatch] single(w=%g,h=%g) vs multi(w=%g,h=%g)\n",
        metrics_single.width, metrics_single.height,
        metrics_multi.width, metrics_multi.height);
      abort();
    }
  }

  /* Route 3: AnnotateImage -- yet another UNCOVERED route-in that renders the
     text with the same font, exercising RenderFreetype on the glyph path. */
  {
    DrawInfo *annotate = CloneDrawInfo(image_info, draw_info);
    if (annotate != (DrawInfo *) NULL) {
      (void) CloneString(&annotate->geometry, "+4+16");
      (void) AnnotateImage(image, annotate, exception);
      (void) DestroyDrawInfo(annotate);
    }
  }

  (void) DestroyDrawInfo(draw_info);
  (void) DestroyImage(image);
  (void) DestroyImageInfo(image_info);
  (void) DestroyExceptionInfo(exception);
  (void) RelinquishUniqueFileResource(font_path);
  free(font_path);
  return 0;
}