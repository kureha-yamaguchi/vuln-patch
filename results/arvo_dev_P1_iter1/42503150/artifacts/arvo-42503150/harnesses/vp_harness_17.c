#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include "MagickCore/MagickCore.h"

/*
 * Root cause under study:
 *   parse_charstrings (FreeType type1 loader) trusts the glyph-count field
 *   from "/CharStrings N dict dup begin" and allocates / indexes based on it.
 *   A hostile Type1 program (the PoC starts "%!PS-AdobeFont ... /Private
 *   /CharStrings 2 ... 433") makes that count disagree with what actually
 *   follows, and FreeType memcpy's past the allocation -> SEGV in
 *   __asan_memcpy under parse_charstrings.
 *
 * The already-walked path is:
 *   BlobToImage -> ReadImage(TTF) -> DrawImage -> RenderMVGContent
 *     -> GetTypeMetrics -> RenderType -> RenderFreetype -> FT_Open_Face
 *
 * This harness deliberately AVOIDS that path. Instead it:
 *   (1) writes the fuzzed Type1 program into draw_info->font as a real
 *       on-disk font file reference, and drives the SAME FreeType loader via
 *       a DIFFERENT public entry point: GetMultilineTypeMetrics + AnnotateImage
 *       (route-in frames annotate.c:753 / annotate.c:223 that the existing
 *       target does not touch). The innermost FreeType fault, if any, now
 *       arrives through a stack that differs above RenderType.
 *   (2) adds a metamorphic oracle around GetTypeMetrics vs
 *       GetMultilineTypeMetrics: for a single text line with no newline,
 *       a correct implementation must report the SAME overall width/height
 *       from both calls. If the loader silently corrupts metrics instead of
 *       crashing (a fix that merely suppresses the SEGV could do this), the
 *       oracle fires where no sanitizer would.
 */

static int initialized = 0;

static void ensure_init(void)
{
  if (!initialized) {
    MagickCoreGenesis((char *) NULL, MagickFalse);
    initialized = 1;
  }
}

/* write bytes to a uniquely-named temp file, return malloc'd path or NULL */
static char *write_temp_font(const uint8_t *data, size_t size)
{
  static unsigned long counter = 0;
  char *path = (char *) malloc(64);
  if (path == (char *) NULL)
    return (char *) NULL;
  snprintf(path, 64, "/tmp/t1fuzz_%lu_%d.pfa", counter++, (int) (size & 0xffff));
  FILE *fp = fopen(path, "wb");
  if (fp == (FILE *) NULL) {
    free(path);
    return (char *) NULL;
  }
  if (size != 0)
    fwrite(data, 1, size, fp);
  fclose(fp);
  return path;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
  if (size < 4)
    return 0;
  if (size > (1u << 20))
    return 0;

  ensure_init();

  /*
   * Keep the PoC bytes-to-API mapping intact: the fuzzed buffer IS the
   * Type1 font program, byte-for-byte. The reference target hands it to
   * BlobToImage; we hand the exact same bytes to the FreeType type1 loader,
   * just through a font-file reference consumed by the annotate path.
   */
  char *font_path = write_temp_font(data, size);
  if (font_path == (char *) NULL)
    return 0;

  ExceptionInfo *exception = AcquireExceptionInfo();
  ImageInfo *image_info = AcquireImageInfo();

  /* A tiny canvas to annotate onto. */
  Image *image = (Image *) NULL;
  {
    Image *img = AcquireImage(image_info, exception);
    if (img != (Image *) NULL) {
      img->columns = 64;
      img->rows = 32;
      if (SetImageExtent(img, img->columns, img->rows, exception) == MagickFalse) {
        img = DestroyImageList(img);
      }
      image = img;
    }
  }

  if (image == (Image *) NULL) {
    image_info = DestroyImageInfo(image_info);
    exception = DestroyExceptionInfo(exception);
    (void) remove(font_path);
    free(font_path);
    return 0;
  }

  DrawInfo *draw_info = CloneDrawInfo(image_info, (DrawInfo *) NULL);
  if (draw_info == (DrawInfo *) NULL) {
    image = DestroyImageList(image);
    image_info = DestroyImageInfo(image_info);
    exception = DestroyExceptionInfo(exception);
    (void) remove(font_path);
    free(font_path);
    return 0;
  }

  /* Point FreeType at our fuzzed Type1 program. */
  if (draw_info->font != (char *) NULL)
    draw_info->font = DestroyString(draw_info->font);
  draw_info->font = ConstantString(font_path);

  /* Single-line text, no embedded newline: metrics from the single-line
     and multiline entry points must agree. */
  if (draw_info->text != (char *) NULL)
    draw_info->text = DestroyString(draw_info->text);
  draw_info->text = ConstantString("Ag");

  draw_info->pointsize = 12.0;

  /*
   * Entry point #1 (route-in annotate.c:753 GetMultilineTypeMetrics) — this
   * is NOT the entry the existing target used. It drives RenderType ->
   * RenderFreetype -> FT_Open_Face -> parse_charstrings with a different
   * frame above it. If the loader faults here, the innermost frame is the
   * same but the stack signature differs from the recorded crash.
   */
  TypeMetric metrics_multi;
  memset(&metrics_multi, 0, sizeof(metrics_multi));
  MagickBooleanType ok_multi =
    GetMultilineTypeMetrics(image, draw_info, &metrics_multi, exception);

  /*
   * Entry point #2 (crash-frame annotate.c:894 GetTypeMetrics) — same
   * parsed font, second call. Re-entrant use of the FreeType loader on the
   * same program exercises repeated open/close of the same malformed face.
   */
  TypeMetric metrics_single;
  memset(&metrics_single, 0, sizeof(metrics_single));
  MagickBooleanType ok_single =
    GetTypeMetrics(image, draw_info, &metrics_single, exception);

  /*
   * Metamorphic oracle: for a single text line with no newline, the overall
   * reported width and height must be identical between the single-line and
   * multiline metrics computations — any correct implementation produces the
   * same bounding box for the same glyphs. A fix that merely papers over the
   * out-of-bounds read inside parse_charstrings (e.g. truncating the glyph
   * table or zero-filling) could leave these two paths disagreeing without
   * tripping any sanitizer.
   */
  if (ok_multi != MagickFalse && ok_single != MagickFalse) {
    double w1 = metrics_single.width,  w2 = metrics_multi.width;
    double h1 = metrics_single.height, h2 = metrics_multi.height;

    /* Only compare finite, non-degenerate results the library accepted. */
    int finite_ok =
      (w1 == w1) && (w2 == w2) && (h1 == h1) && (h2 == h2);  /* NaN guard */

    if (finite_ok) {
      double dw = w1 - w2; if (dw < 0) dw = -dw;
      double dh = h1 - h2; if (dh < 0) dh = -dh;
      /* Allow a tolerant epsilon for rounding across the two code paths. */
      double tol_w = (w1 < 0 ? -w1 : w1) * 0.01 + 1.0;
      double tol_h = (h1 < 0 ? -h1 : h1) * 0.01 + 1.0;
      if (dw > tol_w || dh > tol_h) {
        fprintf(stderr,
          "[oracle:metrics_singleline_vs_multiline] width %g vs %g, "
          "height %g vs %g for identical single-line text\n",
          w1, w2, h1, h2);
        abort();
      }
    }
  }

  /*
   * Entry point #3 (route-in annotate.c:223 AnnotateImage) — actually render
   * the glyphs from the fuzzed font onto the canvas. This drives the loader
   * through yet another caller of GetTypeMetrics/RenderType, a path the
   * existing BlobToImage target never takes.
   */
  {
    DrawInfo *annotate_info = CloneDrawInfo(image_info, draw_info);
    if (annotate_info != (DrawInfo *) NULL) {
      if (annotate_info->geometry != (char *) NULL)
        annotate_info->geometry = DestroyString(annotate_info->geometry);
      annotate_info->geometry = ConstantString("+4+16");
      (void) AnnotateImage(image, annotate_info, exception);
      annotate_info = DestroyDrawInfo(annotate_info);
    }
  }

  draw_info = DestroyDrawInfo(draw_info);
  image = DestroyImageList(image);
  image_info = DestroyImageInfo(image_info);
  exception = DestroyExceptionInfo(exception);

  (void) remove(font_path);
  free(font_path);
  return 0;
}