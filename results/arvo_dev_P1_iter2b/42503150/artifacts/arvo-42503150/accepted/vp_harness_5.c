#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include <MagickWand/MagickWand.h>

/*
 * Root cause: FreeType's Type1 parser (parse_charstrings -> t1_load_keyword ->
 * parse_dict -> T1_Open_Face -> FT_Open_Face) trusts the declared CharStrings
 * count / dict structure in a Type1 font file and dereferences past the real
 * data. ImageMagick reaches it whenever draw_info->font names a font file that
 * FreeType is asked to open.
 *
 * NEW ROUTE: instead of GetTypeMetrics/AnnotateImage/DrawGetTypeMetrics (already
 * covered), we drive the fuzzed bytes in as an actual font FILE and render text
 * with it through the public MagickWand API:
 *   MagickReadImage (xc: canvas) -> DrawSetFont(<fuzzed font path>) ->
 *   MagickAnnotateImage / MagickDrawImage -> RenderType -> RenderFreetype ->
 *   FT_Open_Face -> T1_Face_Init -> parse_dict -> parse_charstrings.
 *
 * The fuzzed bytes are written verbatim (no re-encoding, no length prefix) to a
 * temp file, so the recorded 43-byte Type1 PoC remains a valid seed.
 */

static int g_init = 0;

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
  if (size == 0 || size > (1u << 20))
    return 0;

  if (g_init == 0)
    {
      MagickWandGenesis();
      g_init = 1;
    }

  /* Write the fuzzed font bytes verbatim to a temp file. */
  char font_path[] = "/tmp/fuzz_font_XXXXXX";
  int fd = mkstemp(font_path);
  if (fd < 0)
    return 0;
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

  MagickWand *wand = NewMagickWand();
  if (wand == (MagickWand *) NULL)
    {
      unlink(font_path);
      return 0;
    }

  PixelWand *bg = NewPixelWand();
  if (bg != (PixelWand *) NULL)
    PixelSetColor(bg, "white");

  /* Small canvas to render onto. */
  if (bg != (PixelWand *) NULL)
    (void) MagickNewImage(wand, 64, 32, bg);

  DrawingWand *dw = NewDrawingWand();
  if (dw != (DrawingWand *) NULL)
    {
      PixelWand *fill = NewPixelWand();
      if (fill != (PixelWand *) NULL)
        {
          PixelSetColor(fill, "black");
          DrawSetFillColor(dw, fill);
          DestroyPixelWand(fill);
        }

      /* Point the drawing font at the fuzzed font file -> FreeType T1 parser. */
      (void) DrawSetFont(dw, font_path);
      (void) DrawSetFontSize(dw, 12.0);

      /* First route in: annotate text, which forces metric computation and
         rendering through RenderType -> RenderFreetype -> FT_Open_Face. */
      (void) DrawAnnotation(dw, 2.0, 16.0,
        (const unsigned char *) "AaBbCc 012");

      /* ANCHOR: this flushes the drawing commands into DrawImage ->
         RenderMVGContent -> GetTypeMetrics -> RenderFreetype -> FT_Open_Face ->
         T1_Face_Init -> parse_dict -> parse_charstrings over the fuzzed font. */
      (void) MagickDrawImage(wand, dw);

      /* Second, independent entry into the same region: metric query only. */
      TypeMetric metric;
      (void) DrawGetTypeMetrics(dw, "Aa", MagickFalse, &metric);

      DestroyDrawingWand(dw);
    }

  if (bg != (PixelWand *) NULL)
    DestroyPixelWand(bg);
  DestroyMagickWand(wand);

  unlink(font_path);
  return 0;
}