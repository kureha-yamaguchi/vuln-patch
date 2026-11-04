#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include <MagickCore/MagickCore.h>

/*
 * Root cause under analysis:
 *   parse_charstrings (FreeType type1 loader) reads a count from the Type1
 *   font dict ("/CharStrings N") and uses it to size / index allocations,
 *   then memcpy's glyph data without re-validating that count against the
 *   actual bytes present.  The reported crash drives this via
 *   GetTypeMetrics -> RenderType -> RenderFreetype -> FT_Open_Face when the
 *   PoC Type1 font is installed as the draw font and metrics are requested.
 *
 * The original set already walked:
 *   BlobToImage/ReadImage/ReadTTFImage -> DrawImage -> RenderMVGContent
 *   -> GetTypeMetrics -> RenderType -> RenderFreetype -> FT_Open_Face.
 *
 * This harness keeps the SAME input shape (the PoC bytes = a Type1 font blob)
 * but routes it in through a DIFFERENT entry point and call sequence:
 *
 *   - Write the fuzzed bytes to a temp file and point draw_info->font at it,
 *     so the font is parsed by FT_Open_Face along the SAME root-cause path,
 *     but reached from:
 *        GetMultilineTypeMetrics  (annotate.c:753)  -> RenderType
 *        AnnotateImage            (annotate.c:223)  -> RenderType / DrawImage
 *        FormatMagickCaption      (annotate.c:622)  -> GetMultilineTypeMetrics
 *     None of these are on the already-covered stack; the innermost frame can
 *     still be parse_charstrings but the stack above it differs, and these
 *     routes exercise metrics aggregation code the previous path skipped.
 *
 *   - Add a metamorphic oracle [oracle:metrics-multiline] that no sanitizer
 *     performs: for a well-formed font, the multiline metrics of a single
 *     text line must equal the single-line metrics of that same line.  A fix
 *     that merely suppresses the SEGV but leaves parse_charstrings returning
 *     garbage counts can surface as inconsistent metrics here.
 */

static char *write_temp_font(const uint8_t *data, size_t size)
{
  char *path = (char *) malloc(64);
  if (path == NULL)
    return NULL;
  /* ImageMagick helper gives us a unique temp file registered for cleanup. */
  strcpy(path, "fontXXXXXX");
  if (AcquireUniqueFilename(path) == MagickFalse)
    {
      free(path);
      return NULL;
    }
  FILE *f = fopen(path, "wb");
  if (f == NULL)
    {
      (void) RelinquishUniqueFileResource(path);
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
  static int initialized = 0;
  if (!initialized)
    {
      MagickCoreGenesis("fuzz", MagickFalse);
      initialized = 1;
    }

  if (size < 16 || size > (1u << 20))
    return 0;

  char *font_path = write_temp_font(data, size);
  if (font_path == NULL)
    return 0;

  ExceptionInfo *exception = AcquireExceptionInfo();

  /* A tiny canvas image to carry the drawing context. */
  ImageInfo *image_info = AcquireImageInfo();
  Image *image = AcquireImage(image_info, exception);
  if (image == (Image *) NULL)
    {
      image_info = DestroyImageInfo(image_info);
      exception = DestroyExceptionInfo(exception);
      (void) RelinquishUniqueFileResource(font_path);
      free(font_path);
      return 0;
    }
  image->columns = 64;
  image->rows = 32;
  (void) SetImageExtent(image, image->columns, image->rows, exception);

  /* Build a DrawInfo whose font is the fuzzed Type1 blob. This makes
     FT_Open_Face parse the attacker-controlled font, exercising the SAME
     parse_charstrings root cause but reached via the annotate.c metrics /
     annotate entry points rather than via RenderMVGContent/DrawImage. */
  DrawInfo *draw_info = CloneDrawInfo(image_info, (DrawInfo *) NULL);
  if (draw_info == (DrawInfo *) NULL)
    {
      image = DestroyImage(image);
      image_info = DestroyImageInfo(image_info);
      exception = DestroyExceptionInfo(exception);
      (void) RelinquishUniqueFileResource(font_path);
      free(font_path);
      return 0;
    }

  (void) CloneString(&draw_info->font, font_path);
  (void) CloneString(&draw_info->text, "Ag");
  draw_info->pointsize = 18.0;

  /* ---- Route 1: single-line type metrics (classic path, but we need the
     baseline value for the oracle below). ---- */
  TypeMetric single;
  memset(&single, 0, sizeof(single));
  MagickBooleanType ok_single =
    GetTypeMetrics(image, draw_info, &single, exception);

  /* ---- Route 2: multiline type metrics — a DIFFERENT entry point
     (GetMultilineTypeMetrics -> RenderType). Same font, same parse. ---- */
  TypeMetric multi;
  memset(&multi, 0, sizeof(multi));
  MagickBooleanType ok_multi =
    GetMultilineTypeMetrics(image, draw_info, &multi, exception);

  /* [oracle:metrics-multiline]
     For a single logical line of text (no embedded newline), multiline
     metrics must agree with single-line metrics for ANY correct
     implementation. If both calls report success but disagree wildly on the
     advertised width, the loader produced inconsistent glyph data — a
     symptom the SEGV fix might not address. Guard against the library
     rejecting the font (failure) so we don't false-positive. */
  if (ok_single != MagickFalse && ok_multi != MagickFalse)
    {
      double ws = single.width;
      double wm = multi.width;
      if (ws > 0.0 && wm > 0.0)
        {
          double hi = ws > wm ? ws : wm;
          double lo = ws > wm ? wm : ws;
          /* Single line => widths must be essentially identical. Allow a
             generous tolerance for subpixel/rounding differences. */
          if (hi > (lo * 2.0 + 4.0))
            {
              fprintf(stderr,
                "[oracle:metrics-multiline] single-line width %g disagrees "
                "with multiline width %g for a newline-free string\n",
                ws, wm);
              abort();
            }
        }
    }

  /* ---- Route 3: AnnotateImage — yet another entry (annotate.c:223), which
     re-parses the font and may descend into DrawImage with the same glyph
     data. Different stack to the same region. ---- */
  DrawInfo *annotate_info = CloneDrawInfo(image_info, draw_info);
  if (annotate_info != (DrawInfo *) NULL)
    {
      (void) CloneString(&annotate_info->geometry, "+2+16");
      (void) AnnotateImage(image, annotate_info, exception);
      annotate_info = DestroyDrawInfo(annotate_info);
    }

  /* ---- Route 4: FormatMagickCaption — wraps text using the same font and
     aggregates per-line metrics (annotate.c:622 -> GetMultilineTypeMetrics).
     A caption longer than the canvas forces multiple measurement passes. ---- */
  {
    DrawInfo *caption_info = CloneDrawInfo(image_info, draw_info);
    if (caption_info != (DrawInfo *) NULL)
      {
        char *caption = (char *) malloc(64);
        if (caption != NULL)
          {
            strcpy(caption, "The quick brown fox jumps over the lazy dog");
            TypeMetric cap_metrics;
            memset(&cap_metrics, 0, sizeof(cap_metrics));
            (void) FormatMagickCaption(image, caption_info, MagickTrue,
              &cap_metrics, &caption, exception);
            free(caption);
          }
        caption_info = DestroyDrawInfo(caption_info);
      }
  }

  draw_info = DestroyDrawInfo(draw_info);
  image = DestroyImage(image);
  image_info = DestroyImageInfo(image_info);
  exception = DestroyExceptionInfo(exception);

  (void) RelinquishUniqueFileResource(font_path);
  free(font_path);
  return 0;
}