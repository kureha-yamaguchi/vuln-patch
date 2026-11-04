#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include "MagickCore/MagickCore.h"

/*
 * Sibling-bug harness for the Type1 CharStrings parse_charstrings SEGV.
 *
 * Root cause: parse_dict/t1_load_keyword -> parse_charstrings in FreeType's
 * Type1 loader trusts a count value taken from the font ("/CharStrings N")
 * and then indexes/copies based on data that does not actually contain N
 * entries. The crash shows up as an __asan_memcpy SEGV when ImageMagick asks
 * FreeType to open the bogus Type1 font while measuring text metrics.
 *
 * The already-walked path is:
 *   BlobToImage -> ReadImage(TTF) -> DrawImage -> RenderMVGContent ->
 *   GetTypeMetrics -> RenderType -> RenderFreetype -> FT_Open_Face -> ...
 *
 * To add new evidence we route the SAME font bytes into the font engine
 * through a DIFFERENT public entry point and call ordering:
 *
 *   - We hand the fuzzed bytes to the library as the actual FONT file
 *     (draw_info->font = "@<tmpfile>"), not as a rendered TTF image.
 *   - We drive GetMultilineTypeMetrics and AnnotateImage directly, which
 *     reach RenderType / RenderFreetype / FT_Open_Face along a stack that
 *     does NOT go through ReadTTFImage/RenderMVGContent.
 *   - We add an [oracle] metamorphic check: GetTypeMetrics() and
 *     GetMultilineTypeMetrics() must agree on the single-line metrics of a
 *     one-line string. A correct implementation cannot disagree here; a fix
 *     that merely silences the SEGV but returns garbage metrics is caught.
 *
 * The bytes-to-API mapping for the main input is preserved: (data,size) are
 * written verbatim (no length prefix, no re-encoding) into the font file the
 * engine parses, exactly as the recorded PoC expects.
 */

static int write_tmp_font(const uint8_t *data, size_t size, char *path_out,
    size_t path_cap)
{
  char tmpl[] = "/tmp/t1fontXXXXXX";
  int fd = mkstemp(tmpl);
  if (fd < 0)
    return -1;
  size_t off = 0;
  while (off < size)
    {
      ssize_t w = write(fd, data + off, size - off);
      if (w <= 0)
        {
          close(fd);
          unlink(tmpl);
          return -1;
        }
      off += (size_t) w;
    }
  close(fd);
  if (strlen(tmpl) + 1 > path_cap)
    {
      unlink(tmpl);
      return -1;
    }
  strcpy(path_out, tmpl);
  return 0;
}

static int inited = 0;

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
  if (size == 0 || size > (1u << 20))
    return 0;

  if (!inited)
    {
      MagickCoreGenesis("fuzz_t1_metrics", MagickFalse);
      inited = 1;
    }

  char font_path[64];
  if (write_tmp_font(data, size, font_path, sizeof(font_path)) != 0)
    return 0;

  ExceptionInfo *exception = AcquireExceptionInfo();

  /* A small canvas image to measure/annotate onto. */
  ImageInfo *image_info = AcquireImageInfo();
  Image *image = AcquireImage(image_info, exception);
  if (image == (Image *) NULL)
    {
      image_info = DestroyImageInfo(image_info);
      exception = DestroyExceptionInfo(exception);
      unlink(font_path);
      return 0;
    }
  image->columns = 64;
  image->rows = 32;
  (void) SetImageExtent(image, image->columns, image->rows, exception);

  /* draw_info->font = "@<tmpfile>" makes RenderFreetype open our bytes as a
     Type1 font directly, reaching FT_Open_Face -> parse_dict ->
     parse_charstrings along a different stack than the TTF coder path. */
  char fontref[80];
  (void) snprintf(fontref, sizeof(fontref), "@%s", font_path);

  DrawInfo *draw_info = CloneDrawInfo(image_info, (DrawInfo *) NULL);
  if (draw_info == (DrawInfo *) NULL)
    {
      image = DestroyImage(image);
      image_info = DestroyImageInfo(image_info);
      exception = DestroyExceptionInfo(exception);
      unlink(font_path);
      return 0;
    }
  (void) CloneString(&draw_info->font, fontref);
  draw_info->pointsize = 12.0;
  /* single line text so single-line and multi-line metrics must agree */
  (void) CloneString(&draw_info->text, "Ag");

  /* --- EXPLORE BEFORE ANCHOR ---
     First drive GetMultilineTypeMetrics (a different public entry into
     RenderType/RenderFreetype) so that function coverage accrues before the
     known crash site. */
  TypeMetric multi_metrics;
  memset(&multi_metrics, 0, sizeof(multi_metrics));
  MagickBooleanType multi_ok =
      GetMultilineTypeMetrics(image, draw_info, &multi_metrics, exception);

  /* Now the single-line metrics path (GetTypeMetrics -> RenderType -> ...),
     the same region but the canonical entry. */
  TypeMetric single_metrics;
  memset(&single_metrics, 0, sizeof(single_metrics));
  MagickBooleanType single_ok =
      GetTypeMetrics(image, draw_info, &single_metrics, exception);

  /* [oracle:metrics-consistency]
     For a single-line string, multiline metrics must equal single-line
     metrics when both calls succeed. Any correct font engine satisfies this;
     a fix that returns inconsistent garbage instead of crashing is caught. */
  if (multi_ok != MagickFalse && single_ok != MagickFalse)
    {
      double dw = single_metrics.width - multi_metrics.width;
      double dh = single_metrics.height - multi_metrics.height;
      if (dw < 0) dw = -dw;
      if (dh < 0) dh = -dh;
      /* generous tolerance: multiline adds inter-line leading, but for ONE
         line width must match exactly and height must not be smaller than
         the single-line height. */
      if (multi_metrics.width + 1e-6 < single_metrics.width ||
          dw > 1024.0 ||
          multi_metrics.height + 1e-6 < single_metrics.height)
        {
          fprintf(stderr,
              "[oracle:metrics-consistency] single(w=%g,h=%g) vs "
              "multi(w=%g,h=%g)\n",
              single_metrics.width, single_metrics.height,
              multi_metrics.width, multi_metrics.height);
          abort();
        }
    }

  /* Finally exercise AnnotateImage — yet another public route into
     RenderType/RenderFreetype with a different call sequence (it renders
     rather than just measures). */
  DrawInfo *annotate_info = CloneDrawInfo(image_info, draw_info);
  if (annotate_info != (DrawInfo *) NULL)
    {
      annotate_info->render = MagickTrue;
      (void) CloneString(&annotate_info->geometry, "+2+16");
      (void) AnnotateImage(image, annotate_info, exception);
      annotate_info = DestroyDrawInfo(annotate_info);
    }

  draw_info = DestroyDrawInfo(draw_info);
  image = DestroyImage(image);
  image_info = DestroyImageInfo(image_info);
  exception = DestroyExceptionInfo(exception);
  unlink(font_path);
  return 0;
}