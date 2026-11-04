#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include "MagickCore/MagickCore.h"

/*
 * Root cause under study: parse_charstrings() in FreeType's Type1 loader
 * trusts the CharStrings count parsed from the font dict and later walks
 * entries without revalidating -> SEGV in __asan_memcpy. It is reached
 * through ImageMagick's font-rendering region:
 *   RenderType -> RenderFreetype -> FT_Open_Face -> ... -> parse_charstrings
 *
 * The already-covered path drove the Type1 blob in as an *image* via
 * BlobToImage (ttf coder -> DrawImage -> RenderMVGContent -> GetTypeMetrics).
 *
 * This harness feeds the SAME byte shape (a Type1 PostScript font) as the
 * *font* of a DrawInfo (draw_info->font = "@<tmpfile>"), and drives it in
 * through DIFFERENT public entry points of the same region:
 *   - GetMultilineTypeMetrics  (annotate.c:753)
 *   - GetTypeMetrics           (annotate.c:894)
 *   - AnnotateImage            (annotate.c:223)
 * All of these funnel into RenderType -> RenderFreetype -> FT_Open_Face,
 * so the same faulting frame is reached along stacks this set has not
 * walked. On a fixed build these entry points run to completion and the
 * fuzzer explores from there.
 *
 * Metamorphic oracle [oracle:tm-multiline-single]: for a single-line text
 * with no newlines, GetMultilineTypeMetrics() must return exactly the same
 * glyph metrics as GetTypeMetrics() for any correct implementation --
 * multiline census of a newline-free string is 1 line. A disagreement that
 * survives (both calls succeeded) exposes a metrics-computation bug the
 * sanitizer cannot see.
 */

static int g_init = 0;

static char *write_tmp_font(const uint8_t *data, size_t size)
{
  char *path = (char *) malloc(64);
  if (path == NULL)
    return NULL;
  snprintf(path, 64, "/tmp/t1fuzz_%d_%d.pfa", (int) getpid(), (int) (size & 0xffff));
  FILE *f = fopen(path, "wb");
  if (f == NULL) {
    free(path);
    return NULL;
  }
  if (size != 0)
    fwrite(data, 1, size, f);
  fclose(f);
  return path;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
  if (size < 4 || size > (1u << 20))
    return 0;

  if (g_init == 0) {
    MagickCoreGenesis("fuzz", MagickFalse);
    g_init = 1;
  }

  /* Materialise the fuzzed Type1 font bytes to a file so FreeType's Type1
     loader (parse_dict/parse_charstrings) opens them via FT_OPEN_PATHNAME,
     exactly as RenderFreetype does with draw_info->font. */
  char *font_path = write_tmp_font(data, size);
  if (font_path == NULL)
    return 0;

  ExceptionInfo *exception = AcquireExceptionInfo();
  ImageInfo *image_info = AcquireImageInfo();

  /* A small canvas to render into. */
  Image *image = AcquireImage(image_info, exception);
  if (image == (Image *) NULL) {
    (void) remove(font_path);
    free(font_path);
    image_info = DestroyImageInfo(image_info);
    exception = DestroyExceptionInfo(exception);
    return 0;
  }
  image->columns = 64;
  image->rows = 32;
  (void) SetImageExtent(image, image->columns, image->rows, exception);
  (void) SetImageStorageClass(image, DirectClass, exception);

  /* Build the "@path" font reference that RenderFreetype dereferences. */
  size_t fref_len = strlen(font_path) + 2;
  char *fref = (char *) malloc(fref_len);
  if (fref == NULL) {
    (void) remove(font_path);
    free(font_path);
    image = DestroyImage(image);
    image_info = DestroyImageInfo(image_info);
    exception = DestroyExceptionInfo(exception);
    return 0;
  }
  snprintf(fref, fref_len, "@%s", font_path);

  /* --- Entry path 1: GetMultilineTypeMetrics (route-in annotate.c:753) --- */
  DrawInfo *draw_a = CloneDrawInfo(image_info, (DrawInfo *) NULL);
  if (draw_a != (DrawInfo *) NULL) {
    (void) CloneString(&draw_a->font, fref);
    (void) CloneString(&draw_a->text, "Ag");  /* single line, no newline */

    TypeMetric m_multi, m_single;
    memset(&m_multi, 0, sizeof(m_multi));
    memset(&m_single, 0, sizeof(m_single));

    MagickBooleanType ok_multi =
      GetMultilineTypeMetrics(image, draw_a, &m_multi, exception);

    /* --- Entry path 2: GetTypeMetrics (crash-frame annotate.c:894) --- */
    MagickBooleanType ok_single =
      GetTypeMetrics(image, draw_a, &m_single, exception);

    /* Metamorphic oracle: for a newline-free string the two metric queries
       must agree on glyph extent. Only fire when both calls succeeded, so a
       font the library rejected can never be a false positive. */
    if (ok_multi != MagickFalse && ok_single != MagickFalse) {
      double dw = m_multi.width - m_single.width;
      double da = m_multi.ascent - m_single.ascent;
      double dd = m_multi.descent - m_single.descent;
      if (dw < 0) dw = -dw;
      if (da < 0) da = -da;
      if (dd < 0) dd = -dd;
      /* generous epsilon: only catch gross disagreement, not fp rounding */
      if (dw > 1.0 || da > 1.0 || dd > 1.0) {
        fprintf(stderr,
          "[oracle:tm-multiline-single] single-line metrics disagree: "
          "multi(w=%g a=%g d=%g) vs single(w=%g a=%g d=%g)\n",
          m_multi.width, m_multi.ascent, m_multi.descent,
          m_single.width, m_single.ascent, m_single.descent);
        abort();
      }
    }

    draw_a = DestroyDrawInfo(draw_a);
  }

  /* --- Entry path 3: AnnotateImage (route-in annotate.c:223) ---
     Drives RenderType with render=MagickTrue, a distinct call order into
     the same RenderFreetype/FT_Open_Face region. */
  DrawInfo *draw_b = CloneDrawInfo(image_info, (DrawInfo *) NULL);
  if (draw_b != (DrawInfo *) NULL) {
    (void) CloneString(&draw_b->font, fref);
    (void) CloneString(&draw_b->text, "Xy1");
    (void) CloneString(&draw_b->geometry, "+4+16");
    (void) AnnotateImage(image, draw_b, exception);
    draw_b = DestroyDrawInfo(draw_b);
  }

  free(fref);
  (void) remove(font_path);
  free(font_path);

  image = DestroyImage(image);
  image_info = DestroyImageInfo(image_info);
  exception = DestroyExceptionInfo(exception);
  return 0;
}