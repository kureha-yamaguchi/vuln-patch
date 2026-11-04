#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

/*
 * Root cause: parse_charstrings() in FreeType's Type1 loader trusts the
 * glyph/CharStrings count parsed out of the font's /Private dict.  The PoC
 * "%!PS-AdobeFont\n/Private/CharStrings 2/ 4333" supplies a count that the
 * loader uses to size (and then memcpy into) an array without validating it
 * against the data actually present, leading to the SEGV in __asan_memcpy.
 *
 * The original crash was discovered through BlobToImage -> ReadImage ->
 * ReadTTFImage -> DrawImage -> RenderMVGContent -> GetTypeMetrics ->
 * RenderType -> RenderFreetype -> FT_Open_Face -> ... -> parse_charstrings.
 *
 * To add NEW evidence we route the SAME Type1 font bytes through a DIFFERENT
 * public entry point / call sequence of the touched region:
 *
 *   - We build an in-memory image and set its font to the fuzzed Type1 blob
 *     (written to a unique temp file, referenced via "@path"), then exercise
 *     the TEXT-METRICS family of the annotate.c region directly:
 *       GetTypeMetrics, GetMultilineTypeMetrics, AnnotateImage,
 *       FormatMagickCaption.
 *     These are distinct entry points into RenderType/RenderFreetype that the
 *     already-walked BlobToImage->ReadTTFImage path never touches, so the
 *     stack leading into parse_charstrings differs.
 *
 *   - We add a metamorphic oracle [oracle:metrics_multiline] that no
 *     sanitizer performs: for the SAME DrawInfo and SAME text, the width
 *     reported by GetTypeMetrics (single line) must never exceed the width
 *     reported by GetMultilineTypeMetrics for a single-line string, and
 *     both must be finite/non-negative.  A fix that merely suppressed the
 *     SEGV but left the parsed glyph count producing garbage metrics would
 *     violate this.
 *
 * We call the real MagickCore public API only; nothing is re-implemented.
 */

#include <MagickCore/MagickCore.h>

#include <unistd.h>
#include <math.h>

static int g_inited = 0;

static void ensure_init(void)
{
  if (!g_inited)
    {
      MagickCoreGenesis("fuzz", MagickFalse);
      g_inited = 1;
    }
}

/* Write the fuzzed bytes to a unique temp file and return a malloc'd path,
 * or NULL on failure. */
static char *write_temp_font(const uint8_t *data, size_t size)
{
  char template[] = "/tmp/fuzzfontXXXXXX";
  int fd = mkstemp(template);
  if (fd < 0)
    return NULL;
  size_t off = 0;
  while (off < size)
    {
      ssize_t w = write(fd, data + off, size - off);
      if (w <= 0)
        {
          close(fd);
          unlink(template);
          return NULL;
        }
      off += (size_t) w;
    }
  close(fd);
  return strdup(template);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
  if (size < 1 || size > (1u << 20))
    return 0;

  ensure_init();

  char *font_path = write_temp_font(data, size);
  if (font_path == NULL)
    return 0;

  ExceptionInfo *exception = AcquireExceptionInfo();
  ImageInfo *image_info = AcquireImageInfo();

  /* Create a small canvas image to annotate / measure against. */
  Image *image = (Image *) NULL;
  {
    ImageInfo *ci = CloneImageInfo(image_info);
    (void) CopyMagickString(ci->filename, "xc:white", MagickPathExtent);
    /* Fallback: construct directly if read fails. */
    image = ReadImage(ci, exception);
    ci = DestroyImageInfo(ci);
  }
  if (image == (Image *) NULL)
    {
      /* Build a trivial canvas manually. */
      image = AcquireImage(image_info, exception);
      if (image != (Image *) NULL)
        {
          image->columns = 64;
          image->rows = 32;
          (void) SetImageExtent(image, image->columns, image->rows, exception);
        }
    }

  if (image == (Image *) NULL)
    {
      free(font_path);
      image_info = DestroyImageInfo(image_info);
      exception = DestroyExceptionInfo(exception);
      return 0;
    }

  /* Build a DrawInfo whose font is the fuzzed Type1 blob, referenced via the
   * "@path" convention RenderFreetype uses (font+1 when first char is '@'). */
  DrawInfo *draw_info = CloneDrawInfo(image_info, (DrawInfo *) NULL);
  if (draw_info == (DrawInfo *) NULL)
    {
      free(font_path);
      image = DestroyImage(image);
      image_info = DestroyImageInfo(image_info);
      exception = DestroyExceptionInfo(exception);
      return 0;
    }

  {
    size_t plen = strlen(font_path);
    char *fontref = (char *) malloc(plen + 2);
    if (fontref != NULL)
      {
        fontref[0] = '@';
        memcpy(fontref + 1, font_path, plen + 1);
        (void) CloneString(&draw_info->font, fontref);
        free(fontref);
      }
    else
      {
        (void) CloneString(&draw_info->font, font_path);
      }
  }

  (void) CloneString(&draw_info->text, "Ag");
  draw_info->pointsize = 12.0;
  draw_info->render = MagickFalse;

  /* --- Entry point 1: single-line type metrics --- */
  TypeMetric m_single;
  memset(&m_single, 0, sizeof(m_single));
  MagickBooleanType ok_single =
      GetTypeMetrics(image, draw_info, &m_single, exception);

  /* --- Entry point 2: multiline type metrics (different call path into
   *     RenderType/RenderFreetype) --- */
  TypeMetric m_multi;
  memset(&m_multi, 0, sizeof(m_multi));
  MagickBooleanType ok_multi =
      GetMultilineTypeMetrics(image, draw_info, &m_multi, exception);

  /* --- Metamorphic oracle ---
   * Only applies when both measurements succeeded on the SAME single-line
   * text.  For any correct implementation: metrics must be finite and
   * non-negative, and the multiline width of a single-line string must not
   * be smaller than the single-line width (multiline measures the max over
   * lines, here exactly one line). */
  if (ok_single != MagickFalse && ok_multi != MagickFalse)
    {
      double ws = m_single.width;
      double wm = m_multi.width;

      if (!(isfinite(ws)) || !(isfinite(wm)) ||
          !(isfinite(m_single.height)) || !(isfinite(m_multi.height)))
        {
          fprintf(stderr,
                  "[oracle:metrics_finite] non-finite metric: "
                  "ws=%g wm=%g hs=%g hm=%g\n",
                  ws, wm, m_single.height, m_multi.height);
          abort();
        }

      if (ws < 0.0 || wm < 0.0 ||
          m_single.height < 0.0 || m_multi.height < 0.0)
        {
          fprintf(stderr,
                  "[oracle:metrics_nonneg] negative metric: "
                  "ws=%g wm=%g hs=%g hm=%g\n",
                  ws, wm, m_single.height, m_multi.height);
          abort();
        }

      /* Single-line string: multiline width should cover single-line width
       * (allow small float slack). */
      if (wm + 1e-6 < ws - 1e-3)
        {
          fprintf(stderr,
                  "[oracle:metrics_multiline] multiline width %g < "
                  "single-line width %g for same text\n",
                  wm, ws);
          abort();
        }
    }

  /* --- Entry point 3: AnnotateImage (renders text, yet another route into
   *     RenderType -> RenderFreetype) --- */
  {
    DrawInfo *ann = CloneDrawInfo(image_info, draw_info);
    if (ann != (DrawInfo *) NULL)
      {
        ann->render = MagickTrue;
        (void) CloneString(&ann->geometry, "+2+12");
        (void) AnnotateImage(image, ann, exception);
        ann = DestroyDrawInfo(ann);
      }
  }

  /* --- Entry point 4: FormatMagickCaption (wraps text using the same font,
   *     calls GetTypeMetrics internally) --- */
  {
    DrawInfo *cap = CloneDrawInfo(image_info, draw_info);
    if (cap != (DrawInfo *) NULL)
      {
        char *caption = AcquireString("Ag Bh Ci");
        TypeMetric cm;
        memset(&cm, 0, sizeof(cm));
        cap->render = MagickFalse;
        (void) FormatMagickCaption(image, cap, MagickTrue, &cm, &caption,
                                   exception);
        if (caption != (char *) NULL)
          caption = DestroyString(caption);
        cap = DestroyDrawInfo(cap);
      }
  }

  /* Teardown. */
  draw_info = DestroyDrawInfo(draw_info);
  image = DestroyImage(image);
  image_info = DestroyImageInfo(image_info);
  exception = DestroyExceptionInfo(exception);

  unlink(font_path);
  free(font_path);

  return 0;
}