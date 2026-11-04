#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <math.h>

#include <MagickCore/MagickCore.h>

/* Write the fuzzed bytes to a temp file and return a '@'-free pathname
   suitable for draw_info->font (ImageMagick opens it via FT_Open_Face). */
static char *write_font_tmp(const uint8_t *data, size_t size)
{
  char *path = (char *) malloc(64);
  if (path == NULL)
    return NULL;
  snprintf(path, 64, "/tmp/fz_t1_%d_%p.pfa", (int) getpid(), (void *) path);
  FILE *f = fopen(path, "wb");
  if (f == NULL) {
    free(path);
    return NULL;
  }
  if (size)
    fwrite(data, 1, size, f);
  fclose(f);
  return path;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
  static int inited = 0;
  if (!inited) {
    MagickCoreGenesis("fuzz", MagickFalse);
    inited = 1;
  }

  if (size == 0 || size > (1u << 20))
    return 0;

  char *fontpath = write_font_tmp(data, size);
  if (fontpath == NULL)
    return 0;

  ExceptionInfo *exception = AcquireExceptionInfo();
  ImageInfo *image_info = AcquireImageInfo();

  /* A real raster canvas so rendering (AnnotateImage) has somewhere to draw. */
  Image *image = AcquireImage(image_info, exception);
  if (image != (Image *) NULL) {
    image->columns = 64;
    image->rows = 32;
    (void) SetImageExtent(image, image->columns, image->rows, exception);
    (void) SetImageBackgroundColor(image, exception);
  }

  if (image != (Image *) NULL) {
    DrawInfo *draw_info = CloneDrawInfo(image_info, (DrawInfo *) NULL);
    if (draw_info != (DrawInfo *) NULL) {
      /* Point the font at our Type1 payload. The leading byte is NOT '@'
         so RenderFreetype uses the pathname directly -> FT_Open_Face ->
         T1_Face_Init -> parse_dict -> parse_charstrings. */
      if (draw_info->font != (char *) NULL)
        draw_info->font = DestroyString(draw_info->font);
      draw_info->font = ConstantString(fontpath);

      if (draw_info->text != (char *) NULL)
        draw_info->text = DestroyString(draw_info->text);
      draw_info->text = ConstantString("Ag");
      draw_info->pointsize = 12.0;

      /* ---- Path 1: single-line metrics (different entry: still GetTypeMetrics
              but we compare it against the multiline variant below). ---- */
      TypeMetric single;
      memset(&single, 0, sizeof(single));
      MagickBooleanType ok_single =
        GetTypeMetrics(image, draw_info, &single, exception);

      /* ---- Path 2: multiline metrics entry point (GetMultilineTypeMetrics),
              NOT covered by the prior harness. Same parsed font state. ---- */
      TypeMetric multi;
      memset(&multi, 0, sizeof(multi));
      MagickBooleanType ok_multi =
        GetMultilineTypeMetrics(image, draw_info, &multi, exception);

      /* ---- Metamorphic oracle ----
         For a single-line string, the multiline metrics must agree with the
         single-line metrics: a multiline census of one line is that same line.
         Any correct implementation yields identical text width and bounds for
         a text containing no newline. A disagreement means one path mis-sized
         the glyph run (the exact failure mode the parse_charstrings count
         governs). Only assert when both succeeded and values are finite. */
      if (ok_single != MagickFalse && ok_multi != MagickFalse) {
        double w1 = single.width;
        double w2 = multi.width;
        if (isfinite(w1) && isfinite(w2) && w1 >= 0.0 && w2 >= 0.0) {
          /* Multiline width is a max over lines; for one line it must equal
             the single-line width (allowing a small tolerance). It must never
             be *less* than the single-line width. */
          double tol = 1.0 + 0.05 * (w1 > w2 ? w1 : w2);
          if (w2 + tol < w1) {
            fprintf(stderr,
              "[oracle:metrics-multiline-shrink] single width=%g exceeds "
              "multiline width=%g for single-line text\n", w1, w2);
            abort();
          }
        }
        /* Ascent should be >= descent-negated sanity: bounds consistency. */
        if (isfinite(single.ascent) && isfinite(single.descent)) {
          if (single.ascent < single.descent) {
            fprintf(stderr,
              "[oracle:metrics-ascent-descent] ascent=%g < descent=%g\n",
              single.ascent, single.descent);
            abort();
          }
        }
      }

      /* ---- Path 3: actually render text (AnnotateImage) with the same font,
              exercising RenderFreetype's glyph-drawing path rather than just
              the metrics path. New call graph into the Type1 loader. ---- */
      if (draw_info->text != (char *) NULL) {
        (void) CloneString(&draw_info->geometry, "+2+16");
        (void) AnnotateImage(image, draw_info, exception);
      }

      DestroyDrawInfo(draw_info);
    }
    DestroyImage(image);
  }

  DestroyImageInfo(image_info);
  DestroyExceptionInfo(exception);

  unlink(fontpath);
  free(fontpath);
  return 0;
}