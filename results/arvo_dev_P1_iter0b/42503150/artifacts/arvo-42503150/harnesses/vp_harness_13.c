#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include <MagickCore/MagickCore.h>

/*
 * Sibling-bug harness for the Type1 CharStrings parse SEGV.
 *
 * The original crash was reached via BlobToImage(...) / DrawImage(...) ->
 * GetTypeMetrics -> RenderFreetype -> FT_Open_Face -> ... -> parse_charstrings.
 *
 * This harness deliberately AVOIDS the already-walked BlobToImage/ReadImage
 * route. Instead it writes the fuzzed bytes to a temporary font file and feeds
 * that file directly as a '@font' to the annotation path through
 *   GetMultilineTypeMetrics() and AnnotateImage().
 *
 * Both of those are distinct public entry points (annotate.c) that reach the
 * same RenderType -> RenderFreetype -> FT_Open_Face region, but with a
 * DIFFERENT call stack than GetTypeMetrics-from-RenderMVGContent. So any fault
 * in the Type1 parser is reached along an under-fuzzed path.
 *
 * Additionally, a metamorphic oracle [oracle:metrics-consistency] checks that
 * GetTypeMetrics and GetMultilineTypeMetrics agree on a single-line text: a
 * correct implementation must return identical per-glyph metrics for a text
 * that contains no newline. A fix that merely suppresses the SEGV but leaves
 * the parser returning garbage metrics would be caught here.
 */

static int g_init = 0;

static void ensure_init(void)
{
  if (!g_init) {
    MagickCoreGenesis((char *) NULL, MagickFalse);
    g_init = 1;
  }
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
  if (size < 4 || size > (1u << 20))
    return 0;

  ensure_init();

  /* Write the fuzzed bytes (same byte-to-font mapping as the PoC: the raw
     input IS the font file) to a unique temp file. */
  char font_path[] = "/tmp/fuzzfontXXXXXX";
  int fd = mkstemp(font_path);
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

  /* Small canvas; we only care about font parsing / metrics, not rendering. */
  Image *image = AcquireImage(image_info, exception);
  if (image == (Image *) NULL) {
    image_info = DestroyImageInfo(image_info);
    exception = DestroyExceptionInfo(exception);
    (void) remove(font_path);
    return 0;
  }
  image->columns = 64;
  image->rows = 64;
  if (SetImageExtent(image, image->columns, image->rows, exception) == MagickFalse) {
    image = DestroyImageList(image);
    image_info = DestroyImageInfo(image_info);
    exception = DestroyExceptionInfo(exception);
    (void) remove(font_path);
    return 0;
  }

  DrawInfo *draw_info = CloneDrawInfo(image_info, (DrawInfo *) NULL);
  if (draw_info == (DrawInfo *) NULL) {
    image = DestroyImageList(image);
    image_info = DestroyImageInfo(image_info);
    exception = DestroyExceptionInfo(exception);
    (void) remove(font_path);
    return 0;
  }

  /* Point the font at our fuzzed file via the '@' pathname form that
     RenderFreetype honours. */
  {
    size_t n = strlen(font_path);
    char *fontref = (char *) malloc(n + 2);
    if (fontref == (char *) NULL) {
      draw_info = DestroyDrawInfo(draw_info);
      image = DestroyImageList(image);
      image_info = DestroyImageInfo(image_info);
      exception = DestroyExceptionInfo(exception);
      (void) remove(font_path);
      return 0;
    }
    fontref[0] = '@';
    memcpy(fontref + 1, font_path, n + 1);
    if (draw_info->font != (char *) NULL)
      draw_info->font = DestroyString(draw_info->font);
    draw_info->font = ConstantString(fontref);
    free(fontref);
  }

  /* Single-line text (no newline) so the two metric calls are comparable. */
  if (draw_info->text != (char *) NULL)
    draw_info->text = DestroyString(draw_info->text);
  draw_info->text = ConstantString("AbcDef");

  /* --- Route 1: GetMultilineTypeMetrics (distinct entry into RenderType). */
  TypeMetric metrics_multi;
  memset(&metrics_multi, 0, sizeof(metrics_multi));
  MagickBooleanType ok_multi =
      GetMultilineTypeMetrics(image, draw_info, &metrics_multi, exception);

  /* --- Route 2: GetTypeMetrics (the other distinct public entry). */
  TypeMetric metrics_single;
  memset(&metrics_single, 0, sizeof(metrics_single));
  MagickBooleanType ok_single =
      GetTypeMetrics(image, draw_info, &metrics_single, exception);

  /* Metamorphic oracle: for a single-line text both routes must agree on the
     per-glyph advance / width. Only check when both succeeded and produced
     finite, non-degenerate numbers (guard library-rejected inputs). */
  if (ok_multi != MagickFalse && ok_single != MagickFalse) {
    double w_m = metrics_multi.width;
    double w_s = metrics_single.width;
    double a_m = metrics_multi.max_advance;
    double a_s = metrics_single.max_advance;

    int finite_ok =
        (w_m == w_m) && (w_s == w_s) && (a_m == a_m) && (a_s == a_s);

    if (finite_ok && (w_s > 0.0 || a_s > 0.0)) {
      double wd = w_m - w_s; if (wd < 0) wd = -wd;
      double ad = a_m - a_s; if (ad < 0) ad = -ad;
      double wref = (w_s < 0 ? -w_s : w_s);
      double aref = (a_s < 0 ? -a_s : a_s);
      /* Single-line text through either entry point must give identical
         glyph metrics for any correct implementation. Allow tiny FP slack
         plus a relative tolerance. */
      int width_bad = wd > (1e-3 + 1e-6 * wref);
      int adv_bad = ad > (1e-3 + 1e-6 * aref);
      if (width_bad || adv_bad) {
        fprintf(stderr,
                "[oracle:metrics-consistency] single-line metrics disagree: "
                "multi(width=%g,adv=%g) vs single(width=%g,adv=%g)\n",
                w_m, a_m, w_s, a_s);
        abort();
      }
    }
  }

  /* --- Route 3: AnnotateImage, yet another entry into RenderType ->
     RenderFreetype on the same parsed font. */
  {
    DrawInfo *anno = CloneDrawInfo(image_info, draw_info);
    if (anno != (DrawInfo *) NULL) {
      if (anno->geometry != (char *) NULL)
        anno->geometry = DestroyString(anno->geometry);
      anno->geometry = ConstantString("+10+20");
      (void) AnnotateImage(image, anno, exception);
      anno = DestroyDrawInfo(anno);
    }
  }

  draw_info = DestroyDrawInfo(draw_info);
  image = DestroyImageList(image);
  image_info = DestroyImageInfo(image_info);
  exception = DestroyExceptionInfo(exception);
  (void) remove(font_path);

  return 0;
}