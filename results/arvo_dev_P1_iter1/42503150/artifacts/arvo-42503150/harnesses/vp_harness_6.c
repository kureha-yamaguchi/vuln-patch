#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include <MagickCore/MagickCore.h>

/*
 * Sibling-bug harness for the Type1 CharStrings parse_charstrings SEGV.
 *
 * Root cause: a malformed Type1 font (the "%!PS-AdobeFont" PoC with a bogus
 * "/CharStrings N" count) makes FreeType's parse_charstrings read/copy from
 * memory it never sized for that count. ImageMagick reaches it via the whole
 * annotate -> RenderType -> RenderFreetype -> FT_Open_Face chain whenever it
 * needs type metrics or renders text with that font as draw_info->font.
 *
 * The already-walked path was BlobToImage("TTF:")/DrawImage -> GetTypeMetrics.
 * This harness routes the SAME font bytes into the region through a DIFFERENT
 * public entry: we drop the font to a real file, point draw_info->font at it,
 * and drive the *metrics* query family directly:
 *      GetMultilineTypeMetrics  (annotate.c:753, uncovered)
 *      GetTypeMetrics           (annotate.c:894)
 *      AnnotateImage            (annotate.c:223, uncovered)
 *      FormatMagickCaption      (annotate.c:622, uncovered)
 * Each of these re-enters RenderType/RenderFreetype -> FT_Open_Face along a
 * stack that differs from RenderMVGContent, so a fault here is a sibling.
 *
 * Added oracle: GetTypeMetrics and GetMultilineTypeMetrics must agree on a
 * single-line input (the multiline census of a newline-free string is 1, so
 * the two routines must compute identical width/height). If a "fix" merely
 * suppresses the SEGV by zeroing out one path but not the other, the two
 * metric queries disagree and we catch it where no sanitizer fires.
 */

static int g_init = 0;

static void ensure_init(void)
{
  if (!g_init) {
    MagickCoreGenesis("fuzz", MagickFalse);
    g_init = 1;
  }
}

/* write buffer to a unique temp file, return malloc'd path or NULL */
static char *spill_to_file(const uint8_t *data, size_t size)
{
  char *path = (char *) malloc(64);
  if (path == NULL)
    return NULL;
  snprintf(path, 64, "/tmp/t1fuzz_%d.pfa", (int) (size & 0xffff) ^ (int) (uintptr_t) data);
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
  if (size == 0 || size > (1u << 20))
    return 0;

  ensure_init();

  /* Spill the fuzzed font bytes (PoC shape: %!PS-AdobeFont ...) to disk so
     FreeType's FT_OPEN_PATHNAME path consumes them verbatim. */
  char *fontpath = spill_to_file(data, size);
  if (fontpath == NULL)
    return 0;

  ExceptionInfo *exception = AcquireExceptionInfo();
  ImageInfo *image_info = AcquireImageInfo();

  /* Small canvas to render/measure against. */
  Image *image = AcquireImage(image_info, exception);
  if (image == (Image *) NULL) {
    image_info = DestroyImageInfo(image_info);
    exception = DestroyExceptionInfo(exception);
    (void) remove(fontpath);
    free(fontpath);
    return 0;
  }
  image->columns = 64;
  image->rows = 32;
  if (SetImageExtent(image, image->columns, image->rows, exception) == MagickFalse) {
    image = DestroyImage(image);
    image_info = DestroyImageInfo(image_info);
    exception = DestroyExceptionInfo(exception);
    (void) remove(fontpath);
    free(fontpath);
    return 0;
  }

  DrawInfo *draw_info = CloneDrawInfo(image_info, (DrawInfo *) NULL);
  if (draw_info == (DrawInfo *) NULL) {
    image = DestroyImage(image);
    image_info = DestroyImageInfo(image_info);
    exception = DestroyExceptionInfo(exception);
    (void) remove(fontpath);
    free(fontpath);
    return 0;
  }

  /* Point the font at our spilled Type1 blob. RenderFreetype uses
     draw_info->font directly as the FT_Open_Face pathname. */
  (void) CloneString(&draw_info->font, fontpath);
  draw_info->pointsize = 12.0;

  /* A single-line, newline-free text: MultilineCensus == 1, so the single
     and multiline metrics queries must agree for any correct build. */
  const char *oneline = "Aa09 metrics";
  (void) CloneString(&draw_info->text, oneline);

  TypeMetric m_single, m_multi;
  memset(&m_single, 0, sizeof(m_single));
  memset(&m_multi, 0, sizeof(m_multi));

  /* Entry point A: multiline metrics (uncovered RenderType route). */
  MagickBooleanType ok_multi =
    GetMultilineTypeMetrics(image, draw_info, &m_multi, exception);

  /* Entry point B: single-line metrics (different innermost call order). */
  MagickBooleanType ok_single =
    GetTypeMetrics(image, draw_info, &m_single, exception);

  /* Oracle: for a newline-free string both routines must compute the same
     geometry. A divergence means one path consumed the malformed font while
     the other silently produced a different answer -- a correctness bug that
     no sanitizer reports. Only assert when both succeeded. */
  if (ok_multi != MagickFalse && ok_single != MagickFalse) {
    double dw = m_multi.width - m_single.width;
    double dh = m_multi.height - m_single.height;
    if (dw < 0) dw = -dw;
    if (dh < 0) dh = -dh;
    /* Allow a tiny epsilon for FP; a genuine disagreement is large. */
    if (dw > 1.0 || dh > 1.0) {
      fprintf(stderr,
        "[oracle:metrics-mono] single vs multiline metrics disagree on a "
        "newline-free string: width %g vs %g, height %g vs %g\n",
        m_single.width, m_multi.width, m_single.height, m_multi.height);
      abort();
    }
  }

  /* Entry point C: FormatMagickCaption also measures via GetMultilineTypeMetrics,
     another distinct stack into the same region. */
  {
    DrawInfo *cap_info = CloneDrawInfo(image_info, draw_info);
    if (cap_info != (DrawInfo *) NULL) {
      char *caption = AcquireString("Caption line one");
      if (caption != (char *) NULL) {
        TypeMetric cm;
        memset(&cm, 0, sizeof(cm));
        (void) FormatMagickCaption(image, cap_info, MagickTrue, &cm, &caption,
          exception);
        caption = DestroyString(caption);
      }
      cap_info = DestroyDrawInfo(cap_info);
    }
  }

  /* Entry point D: actually render text onto the canvas via AnnotateImage,
     which flows into DrawImage/RenderFreetype -- yet another stack shape. */
  {
    DrawInfo *ann_info = CloneDrawInfo(image_info, draw_info);
    if (ann_info != (DrawInfo *) NULL) {
      (void) CloneString(&ann_info->geometry, "+4+16");
      (void) AnnotateImage(image, ann_info, exception);
      ann_info = DestroyDrawInfo(ann_info);
    }
  }

  draw_info = DestroyDrawInfo(draw_info);
  image = DestroyImage(image);
  image_info = DestroyImageInfo(image_info);
  exception = DestroyExceptionInfo(exception);

  (void) remove(fontpath);
  free(fontpath);
  return 0;
}