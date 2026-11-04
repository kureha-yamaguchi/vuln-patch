#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include <MagickCore/MagickCore.h>

/*
 * Root cause under study: Type1 font parsing (parse_charstrings in FreeType)
 * is driven from ImageMagick's RenderFreetype when a font file is opened via
 * FT_Open_Face. The recorded PoC is a malformed Type1 (%!PS-AdobeFont ...)
 * font. The known crash path was:
 *     BlobToImage -> ReadTTFImage -> DrawImage -> GetTypeMetrics ->
 *     RenderType -> RenderFreetype -> FT_Open_Face -> parse_charstrings
 *
 * This harness feeds the SAME input shape (the raw font bytes) but routes them
 * through a DIFFERENT public entry point: we write the fuzzed bytes to a temp
 * file, point draw_info->font at it, and drive AnnotateImage /
 * GetMultilineTypeMetrics / GetTypeMetrics directly on a fresh canvas image.
 * That makes RenderFreetype/FT_Open_Face/parse_charstrings reachable along a
 * stack that does NOT pass through ReadTTFImage or RenderMVGContent, i.e. a
 * different call path into the same under-fuzzed region.
 *
 * Added oracle [oracle:metrics-consistency]: for a single logical line of text
 * (no embedded newline), GetMultilineTypeMetrics and GetTypeMetrics must agree
 * on the computed width when both succeed. A correct implementation treats a
 * single-line string identically through both APIs; disagreement signals a
 * state/parsing inconsistency in the font-metric path.
 */

static int g_init = 0;

static void ensure_init(void)
{
  if (!g_init) {
    MagickCoreGenesis("/tmp/fuzz", MagickFalse);
    g_init = 1;
  }
}

/* Write the fuzzed bytes to a temp file; return malloc'd path or NULL. */
static char *write_font_file(const uint8_t *data, size_t size)
{
  char *path = (char *) malloc(64);
  if (path == NULL)
    return NULL;
  snprintf(path, 64, "/tmp/fuzzfont-%d-%u.pfa", (int) getpid(),
    (unsigned) (size ^ 0x9e3779b9u));
  FILE *f = fopen(path, "wb");
  if (f == NULL) {
    free(path);
    return NULL;
  }
  if (size != 0)
    (void) fwrite(data, 1, size, f);
  fclose(f);
  return path;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
  if (size < 4 || size > (1u << 20))
    return 0;

  ensure_init();

  char *font_path = write_font_file(data, size);
  if (font_path == NULL)
    return 0;

  ExceptionInfo *exception = AcquireExceptionInfo();
  ImageInfo *image_info = AcquireImageInfo();

  /* Build a small blank canvas to annotate onto. */
  Image *image = (Image *) NULL;
  {
    ImageInfo *ci = CloneImageInfo(image_info);
    (void) CopyMagickString(ci->filename, "xc:white", MagickPathExtent);
    /* canvas size */
    ci->extract = (char *) NULL;
    Image *canvas = AcquireImage(ci, exception);
    if (canvas != (Image *) NULL) {
      canvas->columns = 64;
      canvas->rows = 32;
      if (SetImageExtent(canvas, canvas->columns, canvas->rows, exception)
            == MagickFalse) {
        canvas = DestroyImageList(canvas);
      } else {
        (void) SetImageBackgroundColor(canvas, exception);
        image = canvas;
      }
    }
    ci = DestroyImageInfo(ci);
  }

  if (image == (Image *) NULL) {
    image_info = DestroyImageInfo(image_info);
    exception = DestroyExceptionInfo(exception);
    (void) remove(font_path);
    free(font_path);
    return 0;
  }

  /* Draw info pointing font at the fuzzed Type1 file. */
  DrawInfo *draw_info = CloneDrawInfo(image_info, (DrawInfo *) NULL);
  if (draw_info->font != (char *) NULL)
    draw_info->font = DestroyString(draw_info->font);
  draw_info->font = ConstantString(font_path);
  (void) CloneString(&draw_info->text, "Ag");  /* single-line text */
  draw_info->pointsize = 12.0;

  /*
   * Metamorphic oracle: compute metrics via both the single-line and the
   * multiline entry point for a string with NO embedded newline. Both route
   * into RenderType -> RenderFreetype -> FT_Open_Face -> parse_charstrings.
   * The two must agree on the text width for any correct implementation.
   */
  TypeMetric m_single, m_multi;
  memset(&m_single, 0, sizeof(m_single));
  memset(&m_multi, 0, sizeof(m_multi));

  MagickBooleanType ok_single =
    GetTypeMetrics(image, draw_info, &m_single, exception);
  MagickBooleanType ok_multi =
    GetMultilineTypeMetrics(image, draw_info, &m_multi, exception);

  if (ok_single != MagickFalse && ok_multi != MagickFalse) {
    double w1 = m_single.width;
    double w2 = m_multi.width;
    double denom = (w1 > w2 ? w1 : w2);
    if (denom < 1.0)
      denom = 1.0;
    double rel = (w1 > w2 ? (w1 - w2) : (w2 - w1)) / denom;
    /* generous tolerance: only a real disagreement should fire */
    if (rel > 0.05) {
      fprintf(stderr,
        "[oracle:metrics-consistency] single-line width %g != multiline "
        "width %g for newline-free text (rel=%g)\n", w1, w2, rel);
      abort();
    }
  }

  /* Now the deeper annotate path: AnnotateImage -> RenderType -> RenderFreetype. */
  (void) CloneString(&draw_info->geometry, "+4+16");
  (void) AnnotateImage(image, draw_info, exception);

  /* Cleanup */
  draw_info = DestroyDrawInfo(draw_info);
  image = DestroyImageList(image);
  image_info = DestroyImageInfo(image_info);
  exception = DestroyExceptionInfo(exception);

  (void) remove(font_path);
  free(font_path);
  return 0;
}