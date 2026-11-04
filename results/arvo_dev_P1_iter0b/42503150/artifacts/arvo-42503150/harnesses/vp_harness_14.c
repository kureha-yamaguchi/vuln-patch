#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

/*
 * Sibling-bug harness for the Type1 CharStrings parse SEGV
 * (parse_charstrings / t1_load_keyword / parse_dict).
 *
 * The original crash was reached via BlobToImage -> ReadImage -> ReadTTFImage
 * -> DrawImage -> ... -> GetTypeMetrics -> RenderFreetype -> FT_Open_Face.
 *
 * To add NEW evidence we DO NOT repeat that call path. Instead we route the
 * SAME fuzzed Type1 font bytes through a DIFFERENT public entry point of the
 * touched region: AnnotateImage / GetMultilineTypeMetrics, by using the font
 * file directly as the draw_info->font ("@file") and exercising both the
 * metrics path and the render path with different call orders. This produces
 * a distinct stack into RenderFreetype -> T1_Open_Face -> parse_charstrings.
 *
 * We also add a metamorphic oracle: GetTypeMetrics and GetMultilineTypeMetrics
 * on single-line text must agree on the baseline metrics (ascent/descent and
 * pixels-per-em) for any correct implementation. A divergence that is not a
 * parse failure is reported as an [oracle] finding.
 */

#include <MagickCore/MagickCore.h>

static int write_tmp_font(const uint8_t *data, size_t size, char *path_out)
{
  /* Create a unique temp file holding the fuzzed font bytes. */
  static unsigned long counter = 0;
  snprintf(path_out, 1024, "/tmp/fuzzfont_%d_%lu.pfa", (int) getpid(),
    counter++);
  FILE *f = fopen(path_out, "wb");
  if (f == (FILE *) NULL)
    return -1;
  if (size != 0)
    (void) fwrite(data, 1, size, f);
  (void) fclose(f);
  return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
  static int initialized = 0;
  char font_path[1024];
  char font_arg[1100];

  if (size == 0 || size > (1u << 20))
    return 0;

  if (initialized == 0)
    {
      MagickCoreGenesis("fuzz", MagickFalse);
      initialized = 1;
    }

  /*
   * The fuzzed bytes ARE the Type1 font (same byte->font mapping that the
   * PoC exercises, just delivered through the font loader rather than through
   * the image-blob path). Write them to a file and reference as "@path".
   */
  if (write_tmp_font(data, size, font_path) != 0)
    return 0;
  snprintf(font_arg, sizeof(font_arg), "@%s", font_path);

  ExceptionInfo *exception = AcquireExceptionInfo();

  /* Build a tiny canvas image to annotate. */
  ImageInfo *image_info = AcquireImageInfo();
  Image *image = AcquireImage(image_info, exception);
  if (image == (Image *) NULL)
    {
      image_info = DestroyImageInfo(image_info);
      exception = DestroyExceptionInfo(exception);
      (void) remove(font_path);
      return 0;
    }
  if (SetImageExtent(image, 64, 32, exception) == MagickFalse)
    {
      image = DestroyImage(image);
      image_info = DestroyImageInfo(image_info);
      exception = DestroyExceptionInfo(exception);
      (void) remove(font_path);
      return 0;
    }

  /* DrawInfo that references the fuzzed font directly. */
  DrawInfo *draw_info = CloneDrawInfo(image_info, (DrawInfo *) NULL);
  if (draw_info == (DrawInfo *) NULL)
    {
      image = DestroyImage(image);
      image_info = DestroyImageInfo(image_info);
      exception = DestroyExceptionInfo(exception);
      (void) remove(font_path);
      return 0;
    }

  if (draw_info->font != (char *) NULL)
    draw_info->font = DestroyString(draw_info->font);
  draw_info->font = ConstantString(font_arg);
  if (draw_info->text != (char *) NULL)
    draw_info->text = DestroyString(draw_info->text);
  draw_info->text = ConstantString("Ag");
  draw_info->pointsize = 12.0;

  /*
   * Entry point 1: GetTypeMetrics.
   * This drives RenderType -> RenderFreetype -> FT_Open_Face -> T1_Open_Face
   * -> parse_dict -> t1_load_keyword -> parse_charstrings on the fuzzed font,
   * but through the font-loader API rather than the image-coder path, so the
   * stack above FT_Open_Face differs from the already-seen crash.
   */
  TypeMetric m_single;
  memset(&m_single, 0, sizeof(m_single));
  MagickBooleanType ok_single =
    GetTypeMetrics(image, draw_info, &m_single, exception);

  /*
   * Entry point 2: GetMultilineTypeMetrics on the SAME single-line text.
   * For a single line, multiline metrics must equal single-line metrics for
   * any correct implementation (same font, same text, same pointsize).
   */
  TypeMetric m_multi;
  memset(&m_multi, 0, sizeof(m_multi));
  MagickBooleanType ok_multi =
    GetMultilineTypeMetrics(image, draw_info, &m_multi, exception);

  /* Metamorphic oracle: only compare when both succeeded. */
  if (ok_single != MagickFalse && ok_multi != MagickFalse)
    {
      /* Ascent/descent and pixels-per-em are intrinsic font properties,
         independent of single vs multiline measurement for one line. */
      double da = m_single.ascent - m_multi.ascent;
      double dd = m_single.descent - m_multi.descent;
      double px = m_single.pixels_per_em.x - m_multi.pixels_per_em.x;
      double py = m_single.pixels_per_em.y - m_multi.pixels_per_em.y;
      if (da < 0) da = -da;
      if (dd < 0) dd = -dd;
      if (px < 0) px = -px;
      if (py < 0) py = -py;

      if (da > 1e-6 || dd > 1e-6 || px > 1e-6 || py > 1e-6)
        {
          fprintf(stderr,
            "[oracle:metrics-consistency] single vs multiline metrics differ "
            "for single-line text: ascent %g/%g descent %g/%g ppem "
            "(%g,%g)/(%g,%g)\n",
            m_single.ascent, m_multi.ascent,
            m_single.descent, m_multi.descent,
            m_single.pixels_per_em.x, m_single.pixels_per_em.y,
            m_multi.pixels_per_em.x, m_multi.pixels_per_em.y);
          abort();
        }

      /* Width must be non-negative and finite for a valid measurement. */
      if (!(m_single.width == m_single.width) /* NaN check */ ||
          m_single.width < 0.0)
        {
          fprintf(stderr,
            "[oracle:metrics-width] GetTypeMetrics returned invalid width %g\n",
            m_single.width);
          abort();
        }
    }

  /*
   * Entry point 3: AnnotateImage with the SAME fuzzed font.
   * This re-enters the Type1 parse through the render (not metrics) path:
   * AnnotateImage -> RenderType -> RenderFreetype. Different call order than
   * the original image-coder stack.
   */
  draw_info->render = MagickTrue;
  if (draw_info->geometry != (char *) NULL)
    draw_info->geometry = DestroyString(draw_info->geometry);
  draw_info->geometry = ConstantString("+4+16");
  (void) AnnotateImage(image, draw_info, exception);

  /* Cleanup. */
  draw_info = DestroyDrawInfo(draw_info);
  image = DestroyImage(image);
  image_info = DestroyImageInfo(image_info);
  exception = DestroyExceptionInfo(exception);
  (void) remove(font_path);

  return 0;
}