#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include <MagickWand/MagickWand.h>
#include <MagickCore/MagickCore.h>

/*
 * Sibling-bug harness for the Type1 CharStrings parse_charstrings SEGV.
 *
 * Root cause: parse_charstrings in FreeType trusts the count declared after
 * "/CharStrings" in the Type1 font dictionary; a declared count that does not
 * match the actual number of entries drives an out-of-bounds memcpy. The
 * original crash was reached via BlobToImage -> ReadImage -> ReadTTFImage ->
 * DrawImage -> RenderMVGContent -> GetTypeMetrics -> RenderType ->
 * RenderFreetype -> FT_Open_Face.
 *
 * This harness keeps the SAME input shape (the raw bytes are a Type1/PostScript
 * font blob) but routes it through a DIFFERENT entry path:
 *
 *   - We materialise the fuzzed bytes as an on-disk font file and point a
 *     DrawInfo->font at it (the '@'-less font-name path through RenderFreetype,
 *     i.e. FT_Open_Face on the pathname directly), then drive
 *     GetMultilineTypeMetrics / AnnotateImage / DrawGetTypeMetrics.
 *
 * This reaches parse_charstrings along annotate.c's AnnotateImage and the
 * MagickWand DrawGetTypeMetrics route rather than the ReadTTFImage/DrawImage
 * MVG route, so the stack to any fault differs. We also add a metamorphic
 * oracle on GetTypeMetrics vs GetMultilineTypeMetrics for a single-line text.
 */

static int initialized = 0;

static void ensure_init(void)
{
  if (!initialized)
    {
      MagickWandGenesis();
      initialized = 1;
    }
}

/* Write the fuzzed bytes to a unique temp file; return malloc'd path or NULL. */
static char *write_font_file(const uint8_t *data, size_t size)
{
  char *path = (char *) malloc(64);
  if (path == NULL)
    return NULL;
  snprintf(path, 64, "/tmp/fuzzfontXXXXXX");
  int fd = mkstemp(path);
  if (fd < 0)
    {
      free(path);
      return NULL;
    }
  size_t off = 0;
  while (off < size)
    {
      ssize_t w = write(fd, data + off, size - off);
      if (w <= 0)
        break;
      off += (size_t) w;
    }
  close(fd);
  return path;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
  if (size < 8 || size > (1u << 20))
    return 0;

  ensure_init();

  char *font_path = write_font_file(data, size);
  if (font_path == NULL)
    return 0;

  ExceptionInfo *exception = AcquireExceptionInfo();

  /* Small canvas so pixel rendering is cheap but still exercises glyphs. */
  ImageInfo *image_info = AcquireImageInfo();
  Image *image = AcquireImage(image_info, exception);
  if (image != (Image *) NULL)
    {
      image->columns = 64;
      image->rows = 32;
      (void) SetImageExtent(image, image->columns, image->rows, exception);

      DrawInfo *draw_info = CloneDrawInfo(image_info, (DrawInfo *) NULL);
      if (draw_info != (DrawInfo *) NULL)
        {
          /* Point the font at the fuzzed blob file -> FT_Open_Face(pathname). */
          if (draw_info->font != (char *) NULL)
            draw_info->font = DestroyString(draw_info->font);
          draw_info->font = ConstantString(font_path);

          if (draw_info->text != (char *) NULL)
            draw_info->text = DestroyString(draw_info->text);
          draw_info->text = ConstantString("Ag");

          draw_info->pointsize = 12.0;

          /* --- Path 1: GetTypeMetrics (single-line metrics) --- */
          TypeMetric metrics_single;
          memset(&metrics_single, 0, sizeof(metrics_single));
          MagickBooleanType ok_single =
            GetTypeMetrics(image, draw_info, &metrics_single, exception);

          /* --- Path 2: GetMultilineTypeMetrics on the SAME single line --- */
          TypeMetric metrics_multi;
          memset(&metrics_multi, 0, sizeof(metrics_multi));
          MagickBooleanType ok_multi =
            GetMultilineTypeMetrics(image, draw_info, &metrics_multi, exception);

          /*
           * Metamorphic oracle: for text containing no newline, the
           * multiline metrics computation reduces to the single-line
           * metrics. Any correct implementation must return the same
           * width and the same text extent for a single line. A fix that
           * merely papered over the CharStrings OOB but left the two
           * routes computing divergent geometry is caught here.
           */
          if (ok_single != MagickFalse && ok_multi != MagickFalse)
            {
              double w1 = metrics_single.width;
              double w2 = metrics_multi.width;
              double diff = w1 - w2;
              if (diff < 0.0)
                diff = -diff;
              /* Guard against NaN/inf and allow tiny float rounding. */
              if (w1 == w1 && w2 == w2 && diff > 1.0)
                {
                  fprintf(stderr,
                    "[oracle:metrics_singleline_mismatch] "
                    "GetTypeMetrics width=%g != GetMultilineTypeMetrics "
                    "width=%g for single-line text\n", w1, w2);
                  abort();
                }
            }

          /* --- Path 3: AnnotateImage drawing path (RenderFreetype glyphs) --- */
          if (draw_info->geometry != (char *) NULL)
            draw_info->geometry = DestroyString(draw_info->geometry);
          draw_info->geometry = ConstantString("+2+16");
          (void) AnnotateImage(image, draw_info, exception);

          (void) DestroyDrawInfo(draw_info);
        }
      (void) DestroyImage(image);
    }

  /* --- Path 4: MagickWand DrawGetTypeMetrics route into the same region --- */
  {
    MagickWand *wand = NewMagickWand();
    if (wand != (MagickWand *) NULL)
      {
        if (MagickNewImage(wand, 64, 32, NULL) != MagickFalse)
          {
            DrawingWand *dw = NewDrawingWand();
            if (dw != (DrawingWand *) NULL)
              {
                (void) DrawSetFont(dw, font_path);
                (void) DrawSetFontSize(dw, 12.0);

                double *m1 = MagickQueryFontMetrics(wand, dw, "Ag");
                if (m1 != (double *) NULL)
                  m1 = (double *) RelinquishMagickMemory(m1);

                double *m2 =
                  MagickQueryMultilineFontMetrics(wand, dw, "Ag");
                if (m2 != (double *) NULL)
                  m2 = (double *) RelinquishMagickMemory(m2);

                (void) DestroyDrawingWand(dw);
              }
          }
        (void) DestroyMagickWand(wand);
      }
  }

  (void) DestroyImageInfo(image_info);
  (void) DestroyExceptionInfo(exception);

  (void) remove(font_path);
  free(font_path);

  return 0;
}