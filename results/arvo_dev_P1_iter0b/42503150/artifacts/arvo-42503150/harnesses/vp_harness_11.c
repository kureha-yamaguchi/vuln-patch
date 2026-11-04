#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include "MagickCore/MagickCore.h"

/*
 * Sibling-bug probe for the Type1 CharStrings parse SEGV
 * (parse_charstrings -> t1_load_keyword -> parse_dict -> T1_Open_Face,
 *  reached through FreeType FT_Open_Face from ImageMagick's RenderFreetype).
 *
 * The already-found crash walks:
 *   BlobToImage -> ReadTTFImage -> DrawImage -> RenderMVGContent
 *     -> GetTypeMetrics -> RenderType -> RenderFreetype -> FT_Open_Face -> ...
 *
 * To add NEW evidence we deliberately AVOID that path. Instead we:
 *
 *   1. Write the fuzzed bytes (the PoC is a malformed Type1 /Private
 *      /CharStrings font) to a temp file and set draw_info->font to it
 *      directly, so the same malformed font reaches FT_Open_Face through a
 *      DIFFERENT entry point than ReadTTFImage/DrawImage: the direct
 *      metrics-measurement entry points GetTypeMetrics and
 *      GetMultilineTypeMetrics on a plain canvas image we build ourselves.
 *
 *      These drive RenderType -> RenderFreetype -> FT_Open_Face with a
 *      caller-controlled font path and a caller-controlled text string,
 *      so the stack to parse_charstrings differs from the TTF coder path
 *      (no RenderMVGContent frame, different DrawInfo state, metrics-only
 *      render mode). A fix that merely hardened the TTF/MVG route would
 *      still fault here.
 *
 *   2. Add a metamorphic oracle [oracle:multiline_ge_single]: for any
 *      correct metrics implementation, the bounding height reported by
 *      GetMultilineTypeMetrics for a multi-line text must be >= the height
 *      reported by GetTypeMetrics for the same text treated as one line,
 *      and widths/advances must be finite and non-negative. If both calls
 *      succeed on the same font yet disagree in a way no correct
 *      implementation could, we abort with a tagged message where no
 *      sanitizer would fire.
 */

static char *write_temp_font(const uint8_t *data, size_t size)
{
  char *path = (char *) AcquireMagickMemory(64);
  if (path == (char *) NULL)
    return (char *) NULL;
  strcpy(path, "/tmp/sibfontXXXXXX");
  int fd = mkstemp(path);
  if (fd < 0)
    {
      path = (char *) RelinquishMagickMemory(path);
      return (char *) NULL;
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

static int finite_nonneg(double v)
{
  /* reject NaN/inf and negatives */
  return (v == v) && (v > -1.0e300) && (v < 1.0e300) && (v >= -1.0);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
  static int inited = 0;
  if (!inited)
    {
      MagickCoreGenesis("fuzz", MagickFalse);
      inited = 1;
    }

  if (size < 4 || size > (1u << 20))
    return 0;

  char *font_path = write_temp_font(data, size);
  if (font_path == (char *) NULL)
    return 0;

  ExceptionInfo *exception = AcquireExceptionInfo();

  /* Build a small canvas image ourselves (do not go through any coder). */
  ImageInfo *image_info = AcquireImageInfo();
  Image *image = AcquireImage(image_info, exception);
  if (image == (Image *) NULL)
    {
      image_info = DestroyImageInfo(image_info);
      exception = DestroyExceptionInfo(exception);
      (void) remove(font_path);
      font_path = (char *) RelinquishMagickMemory(font_path);
      return 0;
    }
  image->columns = 64;
  image->rows = 64;
  (void) SetImageExtent(image, image->columns, image->rows, exception);

  /* DrawInfo pointed at the fuzzed font file -> FT_Open_Face(font). */
  DrawInfo *draw_info = CloneDrawInfo(image_info, (DrawInfo *) NULL);
  if (draw_info->font != (char *) NULL)
    draw_info->font = DestroyString(draw_info->font);
  draw_info->font = ConstantString(font_path);
  if (draw_info->text != (char *) NULL)
    draw_info->text = DestroyString(draw_info->text);
  /* Multi-line text so single vs multiline metrics are meaningfully
     comparable. */
  draw_info->text = ConstantString("Ag\nby\nmW");
  draw_info->pointsize = 12.0;

  TypeMetric single_metrics;
  TypeMetric multi_metrics;
  (void) memset(&single_metrics, 0, sizeof(single_metrics));
  (void) memset(&multi_metrics, 0, sizeof(multi_metrics));

  /* Entry point A: single-line metrics ->
     GetTypeMetrics -> RenderType -> RenderFreetype -> FT_Open_Face -> ... */
  MagickBooleanType ok_single =
    GetTypeMetrics(image, draw_info, &single_metrics, exception);

  /* Entry point B: multiline metrics ->
     GetMultilineTypeMetrics -> (per line) GetTypeMetrics -> ... */
  MagickBooleanType ok_multi =
    GetMultilineTypeMetrics(image, draw_info, &multi_metrics, exception);

  /* Metamorphic oracle: only check when BOTH measurements succeeded,
     i.e. the library accepted the font and produced metrics. A correct
     renderer must produce finite, sane values and the multiline height
     must not be smaller than the single-line height for the same text. */
  if (ok_single != MagickFalse && ok_multi != MagickFalse)
    {
      if (!finite_nonneg(single_metrics.width) ||
          !finite_nonneg(single_metrics.height) ||
          !finite_nonneg(single_metrics.max_advance) ||
          !finite_nonneg(multi_metrics.width) ||
          !finite_nonneg(multi_metrics.height) ||
          !finite_nonneg(multi_metrics.max_advance))
        {
          fprintf(stderr,
            "[oracle:finite_metrics] non-finite/negative metric from font "
            "(single w=%g h=%g adv=%g; multi w=%g h=%g adv=%g)\n",
            single_metrics.width, single_metrics.height,
            single_metrics.max_advance, multi_metrics.width,
            multi_metrics.height, multi_metrics.max_advance);
          abort();
        }

      /* For identical text and font, multiline bounding height must be
         at least the single-line bounding height (3 lines vs folded one). */
      if (multi_metrics.height + 1.0 < single_metrics.height)
        {
          fprintf(stderr,
            "[oracle:multiline_ge_single] multiline height %g < single-line "
            "height %g for identical font/text\n",
            multi_metrics.height, single_metrics.height);
          abort();
        }
    }

  draw_info = DestroyDrawInfo(draw_info);
  image = DestroyImage(image);
  image_info = DestroyImageInfo(image_info);
  exception = DestroyExceptionInfo(exception);

  (void) remove(font_path);
  font_path = (char *) RelinquishMagickMemory(font_path);

  return 0;
}