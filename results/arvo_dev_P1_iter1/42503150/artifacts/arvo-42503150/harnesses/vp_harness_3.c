#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include "MagickCore/MagickCore.h"

/*
 * Root cause under study:
 *   FreeType Type1 loader parse_charstrings() (src/type1/t1load.c) SEGVs
 *   because the /Private/CharStrings <count> dictionary value is trusted and
 *   used to size/drive a copy loop that the font body does not actually back.
 *
 * The already-found crash walked:
 *   BlobToImage -> ReadTTFImage -> DrawImage -> RenderMVGContent ->
 *   GetTypeMetrics -> RenderType -> RenderFreetype -> FT_Open_Face ->
 *   T1_Open_Face -> parse_dict -> t1_load_keyword -> parse_charstrings.
 *
 * This harness keeps the SAME input shape (a raw Type1 PFA font blob) but
 * reaches parse_charstrings along DIFFERENT entry points:
 *   - GetTypeMetrics / GetMultilineTypeMetrics / AnnotateImage on an image
 *     whose draw_info->font points at the font file ("@path" is handled by
 *     RenderFreetype, which strips the '@').
 * These route into T1_Face_Init / T1_Open_Face / parse_charstrings via a
 * stack the existing target never produced.
 *
 * Plus a metamorphic oracle: for a single text line with no newline,
 * GetTypeMetrics and GetMultilineTypeMetrics must agree on the text width,
 * since the multiline census of a newline-free string is one line. A
 * disagreement there signals a correctness bug no sanitizer catches.
 */

static int g_init = 0;

static void ensure_init(void)
{
  if (!g_init)
  {
    MagickCoreGenesis("fuzz", MagickFalse);
    g_init = 1;
  }
}

/* Write the fuzz blob to a temp path usable as a font file. */
static char *write_font_file(const uint8_t *data, size_t size)
{
  static char tmpl[] = "/tmp/fuzzfontXXXXXX";
  char *path;
  int fd;

  path = (char *) malloc(sizeof(tmpl));
  if (path == NULL)
    return NULL;
  memcpy(path, tmpl, sizeof(tmpl));
  fd = mkstemp(path);
  if (fd < 0)
  {
    free(path);
    return NULL;
  }
  if (size > 0)
  {
    size_t off = 0;
    while (off < size)
    {
      ssize_t w = write(fd, data + off, size - off);
      if (w <= 0)
        break;
      off += (size_t) w;
    }
  }
  close(fd);
  return path;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
  ExceptionInfo *exception;
  Image *image;
  ImageInfo *image_info;
  DrawInfo *draw_info;
  char *font_path;
  char font_arg[2048];
  TypeMetric metric_single, metric_multi;
  MagickBooleanType ok_single, ok_multi;

  ensure_init();

  if (size == 0)
    return 0;

  /*
   * The PoC is a Type1 PFA font blob (starts "%!PS-AdobeFont ...").
   * Keep (data,size) verbatim as the font body; the mapping that made the
   * recorded PoC valid is "these bytes ARE the font file".
   */
  font_path = write_font_file(data, size);
  if (font_path == NULL)
    return 0;

  exception = AcquireExceptionInfo();
  image_info = AcquireImageInfo();

  /* A small canvas to render metrics/text onto. */
  image = AcquireImage(image_info, exception);
  if (image == (Image *) NULL)
  {
    (void) remove(font_path);
    free(font_path);
    image_info = DestroyImageInfo(image_info);
    exception = DestroyExceptionInfo(exception);
    return 0;
  }
  if (SetImageExtent(image, 128, 64, exception) == MagickFalse)
  {
    image = DestroyImage(image);
    (void) remove(font_path);
    free(font_path);
    image_info = DestroyImageInfo(image_info);
    exception = DestroyExceptionInfo(exception);
    return 0;
  }

  draw_info = CloneDrawInfo(image_info, (DrawInfo *) NULL);
  if (draw_info == (DrawInfo *) NULL)
  {
    image = DestroyImage(image);
    (void) remove(font_path);
    free(font_path);
    image_info = DestroyImageInfo(image_info);
    exception = DestroyExceptionInfo(exception);
    return 0;
  }

  /*
   * RenderFreetype() treats a leading '@' as "load font from path+1".
   * This forces FT_Open_Face on our fuzzed font file -> T1_Face_Init ->
   * T1_Open_Face -> parse_dict -> parse_charstrings, i.e. the vulnerable
   * region, through the annotate/metrics entry points rather than the TTF
   * coder path the existing target used.
   */
  (void) snprintf(font_arg, sizeof(font_arg), "@%s", font_path);
  (void) CloneString(&draw_info->font, font_arg);
  (void) CloneString(&draw_info->text, "Ag");
  draw_info->pointsize = 18.0;

  /* ---- Entry point 1: single-line type metrics ---- */
  memset(&metric_single, 0, sizeof(metric_single));
  ok_single = GetTypeMetrics(image, draw_info, &metric_single, exception);

  /* ---- Entry point 2: multiline type metrics (different call path) ---- */
  memset(&metric_multi, 0, sizeof(metric_multi));
  ok_multi = GetMultilineTypeMetrics(image, draw_info, &metric_multi,
    exception);

  /*
   * Metamorphic oracle: for a newline-free text string, the single-line and
   * multiline metrics must report the same text width. GetMultilineTypeMetrics
   * iterates lines of draw_info->text; "Ag" has exactly one line, so it must
   * reduce to the single-line case. Any correct implementation agrees here.
   * Only assert when both calls succeeded (so we don't fault on rejected
   * fonts) and produced a finite width.
   */
  if (ok_single != MagickFalse && ok_multi != MagickFalse)
  {
    double ws = metric_single.width;
    double wm = metric_multi.width;
    /* guard against NaN/inf */
    if (ws == ws && wm == wm && ws < 1e18 && wm < 1e18 &&
        ws > -1e18 && wm > -1e18)
    {
      double diff = ws - wm;
      if (diff < 0.0)
        diff = -diff;
      /* multiline width is the max over lines; for one line it equals single */
      if (diff > 1.0 + 0.001 * (ws < 0 ? -ws : ws))
      {
        fprintf(stderr,
          "[oracle:ml-width-mismatch] single=%g multiline=%g for one-line "
          "text\n", ws, wm);
        abort();
      }
    }
  }

  /* ---- Entry point 3: AnnotateImage (DrawImage-less render path) ---- */
  {
    DrawInfo *annotate_info = CloneDrawInfo(image_info, draw_info);
    if (annotate_info != (DrawInfo *) NULL)
    {
      (void) CloneString(&annotate_info->geometry, "+4+20");
      (void) AnnotateImage(image, annotate_info, exception);
      annotate_info = DestroyDrawInfo(annotate_info);
    }
  }

  /* ---- Entry point 4: full MVG render via DrawImage, using same font ---- */
  {
    DrawInfo *mvg_info = CloneDrawInfo(image_info, (DrawInfo *) NULL);
    if (mvg_info != (DrawInfo *) NULL)
    {
      char primitive[2200];
      (void) CloneString(&mvg_info->font, font_arg);
      (void) snprintf(primitive, sizeof(primitive),
        "font '%s' font-size 18 text 4,20 'Ag'", font_path);
      (void) CloneString(&mvg_info->primitive, primitive);
      (void) DrawImage(image, mvg_info, exception);
      mvg_info = DestroyDrawInfo(mvg_info);
    }
  }

  draw_info = DestroyDrawInfo(draw_info);
  image = DestroyImage(image);
  image_info = DestroyImageInfo(image_info);
  exception = DestroyExceptionInfo(exception);

  (void) remove(font_path);
  free(font_path);

  return 0;
}