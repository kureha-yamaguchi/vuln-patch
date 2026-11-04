#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include "MagickCore/MagickCore.h"

/*
 * Root cause: the Type1 font parser (parse_charstrings) trusts an
 * attacker-controlled count/length taken from the "/CharStrings N" token and
 * uses it to drive a memcpy without validating it against the actual remaining
 * font data. The reported crash reaches that site via GetTypeMetrics ->
 * RenderType -> RenderFreetype -> FT_Open_Face while rendering MVG text.
 *
 * This harness routes the SAME font-bytes input through a DIFFERENT entry
 * point family into the same vulnerable region:
 *
 *   AnnotateImage()  (rather than GetTypeMetrics via RenderMVGContent)
 *   GetMultilineTypeMetrics()
 *
 * Both ultimately call RenderType -> RenderFreetype -> FT_Open_Face with a
 * font supplied as "@<tempfile>" (draw_info->font), which is exactly how the
 * original path loads the Type1 font. The stack into parse_charstrings differs
 * (AnnotateImage / GetMultilineTypeMetrics instead of RenderMVGContent), so a
 * fault here is a sibling path the fix may not have hardened.
 *
 * In addition, a metamorphic oracle compares the text metrics produced by
 * GetTypeMetrics (single-line) against GetMultilineTypeMetrics for a
 * single-line caption: for a string with no embedded newline both must agree
 * on the overall text width, since GetMultilineTypeMetrics splits on '\n' and
 * a one-line string is its own single line. A disagreement reveals a logic
 * fault that no sanitizer would catch.
 */

static int write_tmp_font(const uint8_t *data, size_t size, char *path_out,
                          size_t path_cap)
{
  char tmpl[] = "/tmp/t1fontXXXXXX";
  int fd = mkstemp(tmpl);
  if (fd < 0)
    return -1;
  size_t off = 0;
  while (off < size) {
    ssize_t w = write(fd, data + off, size - off);
    if (w <= 0) {
      close(fd);
      unlink(tmpl);
      return -1;
    }
    off += (size_t) w;
  }
  close(fd);
  if (strlen(tmpl) + 1 > path_cap) {
    unlink(tmpl);
    return -1;
  }
  strcpy(path_out, tmpl);
  return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
  if (size < 4)
    return 0;

  static int initialized = 0;
  if (!initialized) {
    MagickCoreGenesis((char *) NULL, MagickFalse);
    initialized = 1;
  }

  /* Persist the fuzzed font bytes to a temp file; FreeType/Type1 loads it
     via the "@path" font reference used by draw_info->font. */
  char fontpath[64];
  if (write_tmp_font(data, size, fontpath, sizeof(fontpath)) != 0)
    return 0;

  char atfont[80];
  snprintf(atfont, sizeof(atfont), "@%s", fontpath);

  ExceptionInfo *exception = AcquireExceptionInfo();
  ImageInfo *image_info = AcquireImageInfo();

  /* Build a small canvas image to annotate. */
  Image *image = (Image *) NULL;
  {
    ImageInfo *ci = CloneImageInfo(image_info);
    CopyMagickString(ci->filename, "xc:white", MagickPathExtent);
    /* Give it an explicit size so ReadImage produces a canvas. */
    CloneString(&ci->size, "40x40");
    image = ReadImage(ci, exception);
    ci = DestroyImageInfo(ci);
  }

  if (image == (Image *) NULL) {
    /* Fall back: create an image directly. */
    image = AcquireImage(image_info, exception);
    if (image != (Image *) NULL) {
      image->columns = 40;
      image->rows = 40;
      (void) SetImageExtent(image, 40, 40, exception);
    }
  }

  if (image != (Image *) NULL) {
    /* ---- Route 1: GetMultilineTypeMetrics (sibling entry into RenderType) ---- */
    DrawInfo *di = CloneDrawInfo(image_info, (DrawInfo *) NULL);
    if (di != (DrawInfo *) NULL) {
      CloneString(&di->font, atfont);
      CloneString(&di->text, "Az");
      di->pointsize = 12.0;

      TypeMetric m_multi;
      memset(&m_multi, 0, sizeof(m_multi));
      MagickBooleanType s_multi =
        GetMultilineTypeMetrics(image, di, &m_multi, exception);

      /* ---- Route 2: GetTypeMetrics (the already-covered call), used only
         as the metamorphic reference for a single-line string. ---- */
      TypeMetric m_single;
      memset(&m_single, 0, sizeof(m_single));
      MagickBooleanType s_single =
        GetTypeMetrics(image, di, &m_single, exception);

      /* Metamorphic oracle: for a single-line text (no '\n'), the multiline
         metric width must equal the single-line metric width. */
      if (s_multi != MagickFalse && s_single != MagickFalse) {
        double wa = m_multi.width;
        double wb = m_single.width;
        double diff = wa - wb;
        if (diff < 0) diff = -diff;
        double scale = (wa > wb ? wa : wb);
        if (scale < 0) scale = -scale;
        /* allow tiny FP slack; flag genuine divergence */
        if (diff > 1.0 + 0.01 * scale) {
          fprintf(stderr,
            "[oracle:multiline_singleline_width] single-line width %g != "
            "multiline width %g for newline-free text\n", wb, wa);
          abort();
        }
      }

      di = DestroyDrawInfo(di);
    }

    /* ---- Route 3: AnnotateImage (distinct stack into RenderType/RenderFreetype) ---- */
    DrawInfo *di2 = CloneDrawInfo(image_info, (DrawInfo *) NULL);
    if (di2 != (DrawInfo *) NULL) {
      CloneString(&di2->font, atfont);
      CloneString(&di2->text, "Hello\nWorld");
      di2->pointsize = 14.0;
      CloneString(&di2->geometry, "+2+12");
      (void) AnnotateImage(image, di2, exception);
      di2 = DestroyDrawInfo(di2);
    }

    image = DestroyImage(image);
  }

  image_info = DestroyImageInfo(image_info);
  exception = DestroyExceptionInfo(exception);
  unlink(fontpath);
  return 0;
}