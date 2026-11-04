#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

/*
 * Sibling-bug harness for the Type1 CharStrings SEGV (parse_charstrings).
 *
 * Root cause: parse_charstrings in FreeType trusts the count declared after
 * "/CharStrings N" in the Type1 private dict and later walks/copies entries
 * without checking that the actual number of entries present matches that
 * count (or that the dict is well-formed). The original crash entered through
 * BlobToImage -> ReadImage -> ReadTTFImage -> DrawImage -> GetTypeMetrics ->
 * RenderFreetype -> FT_Open_Face -> ... -> parse_charstrings, a memcpy SEGV.
 *
 * To add NEW evidence rather than re-walk that path, this harness:
 *   - writes the fuzzed bytes (the PoC shape is a Type1 PFA font) to a temp
 *     file and sets it as draw_info->font ('@path' form), then drives the font
 *     parser through DIFFERENT public entry points in the annotate region:
 *         GetMultilineTypeMetrics  (annotate.c:753)
 *         AnnotateImage            (annotate.c:223)
 *     Both reach RenderType -> RenderFreetype -> FT_Open_Face along a stack
 *     that differs from the GetTypeMetrics-via-RenderMVGContent path, so any
 *     fault surfaces with a distinct innermost-to-outermost signature.
 *   - adds a metamorphic oracle: GetTypeMetrics and GetMultilineTypeMetrics
 *     must agree on single-line text (a single line has the same width and a
 *     height no larger than the multiline census). A correct implementation
 *     cannot report a multiline height SMALLER than the single-line height for
 *     identical one-line text; if it does, the font metric state was corrupted
 *     (e.g. by a partially-parsed CharStrings dict) in a way no sanitizer sees.
 */

#include <MagickCore/MagickCore.h>

static char *write_temp_font(const uint8_t *data, size_t size)
{
  char *tmpl = (char *) malloc(32);
  if (tmpl == (char *) NULL)
    return (char *) NULL;
  strcpy(tmpl, "/tmp/t1fuzzXXXXXX");
  int fd = mkstemp(tmpl);
  if (fd < 0)
    {
      free(tmpl);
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
  return tmpl;
}

static int g_init = 0;

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
  if (size < 4 || size > (1u << 20))
    return 0;

  if (g_init == 0)
    {
      MagickCoreGenesis("fuzz", MagickFalse);
      g_init = 1;
    }

  char *fontpath = write_temp_font(data, size);
  if (fontpath == (char *) NULL)
    return 0;

  ExceptionInfo *exception = AcquireExceptionInfo();
  ImageInfo *image_info = AcquireImageInfo();

  /* A small canvas; font rendering/metrics need a valid image. */
  Image *image = AcquireImage(image_info, exception);
  if (image == (Image *) NULL)
    {
      image_info = DestroyImageInfo(image_info);
      exception = DestroyExceptionInfo(exception);
      (void) remove(fontpath);
      free(fontpath);
      return 0;
    }
  image->columns = 64;
  image->rows = 64;
  if (SetImageExtent(image, image->columns, image->rows, exception) == MagickFalse)
    {
      image = DestroyImage(image);
      image_info = DestroyImageInfo(image_info);
      exception = DestroyExceptionInfo(exception);
      (void) remove(fontpath);
      free(fontpath);
      return 0;
    }

  /* draw_info->font uses the '@path' form so RenderFreetype opens our blob
     as a Type1 face, driving parse_charstrings. */
  char *fontspec = (char *) malloc(strlen(fontpath) + 2);
  if (fontspec == (char *) NULL)
    {
      image = DestroyImage(image);
      image_info = DestroyImageInfo(image_info);
      exception = DestroyExceptionInfo(exception);
      (void) remove(fontpath);
      free(fontpath);
      return 0;
    }
  fontspec[0] = '@';
  strcpy(fontspec + 1, fontpath);

  DrawInfo *draw_info = CloneDrawInfo(image_info, (DrawInfo *) NULL);
  if (draw_info == (DrawInfo *) NULL)
    {
      free(fontspec);
      image = DestroyImage(image);
      image_info = DestroyImageInfo(image_info);
      exception = DestroyExceptionInfo(exception);
      (void) remove(fontpath);
      free(fontpath);
      return 0;
    }

  (void) CloneString(&draw_info->font, fontspec);
  (void) CloneString(&draw_info->text, "Ag");  /* single line */
  draw_info->pointsize = 12.0;

  /* --- Path 1: GetTypeMetrics (RenderType -> RenderFreetype) --- */
  TypeMetric single;
  (void) memset(&single, 0, sizeof(single));
  MagickBooleanType ok_single =
    GetTypeMetrics(image, draw_info, &single, exception);

  /* --- Path 2: GetMultilineTypeMetrics on the SAME single-line text.
     Different entry point into the same region -> distinct stack to the
     same fault, and feeds the oracle. --- */
  TypeMetric multi;
  (void) memset(&multi, 0, sizeof(multi));
  MagickBooleanType ok_multi =
    GetMultilineTypeMetrics(image, draw_info, &multi, exception);

  /* Metamorphic oracle: for identical single-line text, multiline metrics
     must not report a SMALLER text height than the single-line metrics, and
     the reported width of a single line must match. Any correct font-metric
     implementation satisfies this; a mismatch means metric state was
     corrupted by a malformed/partially-parsed font (the CharStrings root
     cause) in a way ASan cannot observe. Only check when both succeeded. */
  if ((ok_single != MagickFalse) && (ok_multi != MagickFalse))
    {
      const double eps = 1.0e-3;
      if (multi.height + eps < single.height)
        {
          fprintf(stderr,
            "[oracle:t1_metrics_height] multiline height %g < single-line "
            "height %g for identical one-line text\n",
            multi.height, single.height);
          abort();
        }
      /* Single line through the multiline path should preserve width. */
      if (single.width > eps)
        {
          double rel = (multi.width - single.width) / single.width;
          if (rel < 0.0)
            rel = -rel;
          if (rel > 0.5)
            {
              fprintf(stderr,
                "[oracle:t1_metrics_width] single-line width disagreement: "
                "single=%g multi=%g\n", single.width, multi.width);
              abort();
            }
        }
    }

  /* --- Path 3: AnnotateImage, yet another route into RenderFreetype,
     actually rasterising the glyphs (exercises the outline/charstring
     interpreter further than metrics-only paths). --- */
  (void) CloneString(&draw_info->geometry, "+4+16");
  (void) AnnotateImage(image, draw_info, exception);

  /* cleanup */
  draw_info = DestroyDrawInfo(draw_info);
  free(fontspec);
  image = DestroyImage(image);
  image_info = DestroyImageInfo(image_info);
  exception = DestroyExceptionInfo(exception);
  (void) remove(fontpath);
  free(fontpath);

  return 0;
}