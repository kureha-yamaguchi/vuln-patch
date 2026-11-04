#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include <MagickCore/MagickCore.h>

/*
 * Sibling-bug harness for the Type1 CharStrings parse_charstrings SEGV.
 *
 * Root cause: a malformed embedded Type1 font ("%!PS-AdobeFont ... /Private
 * /CharStrings N ...") drives FreeType's parse_charstrings along a path whose
 * count/size assumptions the input violates, producing an OOB memcpy. The
 * original set reaches this via BlobToImage(TTF) -> DrawImage -> GetTypeMetrics
 * -> RenderFreetype -> FT_Open_Face -> parse_charstrings, i.e. the implicit
 * metrics rendering inside ReadTTFImage.
 *
 * To add NEW evidence we route the SAME input shape through a DIFFERENT entry
 * sequence of the same region: we load the fuzzed bytes directly as a Type1
 * font file and then invoke the metrics / annotation code paths explicitly via
 * the public MagickCore API (GetMultilineTypeMetrics, AnnotateImage,
 * GetTypeMetrics) by setting draw_info->font to the "@file" form. This reaches
 * RenderType -> RenderFreetype -> FT_Open_Face -> parse_charstrings along a
 * stack that does NOT go through ReadTTFImage/RenderMVGContent, so the crash
 * (if any) surfaces on a different path, and differences between the metrics
 * routines become observable.
 *
 * We also add a metamorphic oracle: GetTypeMetrics and GetMultilineTypeMetrics
 * on a single-line text must agree on the bounding width/height (the multiline
 * variant degenerates to the single-line one for a newline-free string). A
 * disagreement that is not explained by a library-reported failure indicates a
 * state-dependent miscomputation in the shared RenderType/RenderFreetype path.
 */

static char *write_temp_font(const uint8_t *data, size_t size)
{
  /* Build a unique temp path and write the fuzzed bytes verbatim (same
     bytes-to-API mapping as the reference: no re-encoding). */
  char *path = (char *) AcquireMagickMemory(64);
  if (path == (char *) NULL)
    return (char *) NULL;
  (void) FormatLocaleString(path, 64, "/tmp/fz-%d-%p.pfa",
    (int) (size & 0xffff), (void *) data);
  FILE *f = fopen(path, "wb");
  if (f == (FILE *) NULL)
    {
      path = (char *) RelinquishMagickMemory(path);
      return (char *) NULL;
    }
  if (size != 0)
    (void) fwrite(data, 1, size, f);
  (void) fclose(f);
  return path;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
  static int initialized = 0;
  if (initialized == 0)
    {
      MagickCoreGenesis("fuzz", MagickFalse);
      initialized = 1;
    }

  if (size < 16 || size > (1u << 20))
    return 0;

  /* Require the Type1 PostScript font magic so the input is routed into the
     Type1 driver (the region owning parse_charstrings). Mutations of the PoC
     keep this prefix; unrelated inputs are cheaply skipped. */
  if (memcmp(data, "%!PS-AdobeFont", 14) != 0 &&
      memcmp(data, "%!FontType1",    11) != 0 &&
      memcmp(data, "%!PS",            4) != 0)
    return 0;

  char *font_path = write_temp_font(data, size);
  if (font_path == (char *) NULL)
    return 0;

  ExceptionInfo *exception = AcquireExceptionInfo();
  ImageInfo *image_info = AcquireImageInfo();

  /* Small canvas image to render text metrics against. */
  Image *image = AcquireImage(image_info, exception);
  if (image != (Image *) NULL)
    {
      image->columns = 64;
      image->rows = 64;
      (void) SetImageExtent(image, image->columns, image->rows, exception);

      DrawInfo *draw_info = CloneDrawInfo(image_info, (DrawInfo *) NULL);
      if (draw_info != (DrawInfo *) NULL)
        {
          /* "@path" tells RenderFreetype to open the Type1 font directly,
             driving FT_Open_Face -> parse_charstrings on the fuzzed file. */
          size_t need = strlen(font_path) + 2;
          char *fontspec = (char *) AcquireMagickMemory(need);
          if (fontspec != (char *) NULL)
            {
              (void) FormatLocaleString(fontspec, need, "@%s", font_path);
              (void) CloneString(&draw_info->font, fontspec);
              fontspec = (char *) RelinquishMagickMemory(fontspec);
            }
          else
            {
              (void) CloneString(&draw_info->font, font_path);
            }

          (void) CloneString(&draw_info->text, "Ag");
          draw_info->pointsize = 12.0;

          /* Path A: single-line metrics. */
          TypeMetric metric_single;
          (void) memset(&metric_single, 0, sizeof(metric_single));
          MagickBooleanType ok_single =
            GetTypeMetrics(image, draw_info, &metric_single, exception);

          /* Path B: multiline metrics on the same newline-free text.
             Routes through GetMultilineTypeMetrics -> RenderType ->
             RenderFreetype along a different call sequence. */
          TypeMetric metric_multi;
          (void) memset(&metric_multi, 0, sizeof(metric_multi));
          MagickBooleanType ok_multi =
            GetMultilineTypeMetrics(image, draw_info, &metric_multi, exception);

          /* Metamorphic oracle: for a single-line (no '\n') string both
             metric routines must produce the same text extent. Only compare
             when BOTH succeeded, so a font the library legitimately rejected
             does not raise a false positive. */
          if (ok_single != MagickFalse && ok_multi != MagickFalse)
            {
              double ws = metric_single.width;
              double wm = metric_multi.width;
              double hs = metric_single.height;
              double hm = metric_multi.height;
              double tol_w = (ws > wm ? ws : wm) * 0.01 + 1.0;
              double tol_h = (hs > hm ? hs : hm) * 0.01 + 1.0;
              double dw = ws > wm ? ws - wm : wm - ws;
              double dh = hs > hm ? hs - hm : hm - hs;
              if (dw > tol_w || dh > tol_h)
                {
                  fprintf(stderr,
                    "[oracle:metrics-single-vs-multi] single(w=%g,h=%g) != "
                    "multi(w=%g,h=%g) for newline-free text\n",
                    ws, hs, wm, hm);
                  abort();
                }
            }

          /* Path C: actually render the annotation (render path, not just
             metrics), exercising RenderFreetype's glyph-tracing branch too. */
          draw_info->render = MagickTrue;
          (void) CloneString(&draw_info->geometry, "+4+16");
          (void) AnnotateImage(image, draw_info, exception);

          draw_info = DestroyDrawInfo(draw_info);
        }
      image = DestroyImage(image);
    }

  image_info = DestroyImageInfo(image_info);
  exception = DestroyExceptionInfo(exception);

  (void) remove(font_path);
  font_path = (char *) RelinquishMagickMemory(font_path);

  return 0;
}