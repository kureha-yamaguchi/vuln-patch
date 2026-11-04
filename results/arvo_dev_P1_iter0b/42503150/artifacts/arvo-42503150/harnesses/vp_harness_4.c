#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

/*
 * Sibling-bug harness for the Type1 font parse_charstrings SEGV.
 *
 * Root cause: parse_charstrings / parse_dict in FreeType's Type1 loader
 * trusts a count token (e.g. "/CharStrings 2" vs "/ Private/CharStrings 2")
 * read from the PS font program and uses it to drive a copy without
 * validating it against what the stream actually contains. The PoC is a
 * tiny .pfa/Type1 program; ImageMagick feeds the font file to FreeType via
 * FT_Open_Face during text metric computation.
 *
 * The already-found crash walks:
 *   BlobToImage -> ReadTTFImage -> DrawImage -> RenderMVGContent
 *     -> GetTypeMetrics -> RenderType -> RenderFreetype -> FT_Open_Face
 *
 * To add NEW evidence we route the SAME input shape (a Type1 font byte
 * blob) through a DIFFERENT public entry point: write the fuzzed bytes to a
 * temp file, point draw_info->font at it with a leading '@' (so RenderFreetype
 * uses font+1 as a pathname), and drive it through:
 *
 *   GetMultilineTypeMetrics(...)   [route-in annotate.c:753]
 *   GetTypeMetrics(...)            [metrics path, newline-free text]
 *   AnnotateImage(...)             [render path, a different call order]
 *
 * All three ultimately re-enter RenderType -> RenderFreetype ->
 * FT_Open_Face -> parse_charstrings, but the stack ABOVE the font loader
 * differs from the ReadTTFImage/DrawImage/RenderMVGContent path, so a fault
 * at the same innermost frame reached this way is a distinct finding, and a
 * fault in the annotate glyph-walking code (metrics accumulation) above the
 * loader is a sibling.
 *
 * We also add a tagged metamorphic oracle: GetTypeMetrics on single-line
 * text and GetMultilineTypeMetrics on the same (newline-free) text must
 * agree on text width, since multiline reduces to single-line when there is
 * exactly one line. A divergence that no sanitizer would flag is reported
 * via [oracle:...] + abort().
 */

#include <MagickCore/MagickCore.h>

static int g_init = 0;

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
  if (size < 4 || size > (1u << 20))
    return 0;

  if (!g_init) {
    MagickCoreGenesis("fuzz", MagickFalse);
    g_init = 1;
  }

  /* Write the fuzzed font bytes to a unique temp file. The PoC is a Type1
     font program; FreeType opens it by pathname via RenderFreetype. */
  ExceptionInfo *exception = AcquireExceptionInfo();

  char font_path[] = "/tmp/fuzzfontXXXXXX";
  int fd = mkstemp(font_path);
  if (fd < 0) {
    exception = DestroyExceptionInfo(exception);
    return 0;
  }
  {
    size_t off = 0;
    while (off < size) {
      ssize_t w = write(fd, data + off, size - off);
      if (w <= 0) break;
      off += (size_t) w;
    }
  }
  close(fd);

  /* A tiny canvas image to annotate / measure against. */
  ImageInfo *image_info = AcquireImageInfo();
  Image *image = AcquireImage(image_info, exception);
  if (image == (Image *) NULL) {
    (void) remove(font_path);
    image_info = DestroyImageInfo(image_info);
    exception = DestroyExceptionInfo(exception);
    return 0;
  }
  image->columns = 64;
  image->rows = 64;
  if (SetImageExtent(image, image->columns, image->rows, exception) == MagickFalse) {
    image = DestroyImage(image);
    (void) remove(font_path);
    image_info = DestroyImageInfo(image_info);
    exception = DestroyExceptionInfo(exception);
    return 0;
  }

  DrawInfo *draw_info = CloneDrawInfo(image_info, (DrawInfo *) NULL);
  if (draw_info == (DrawInfo *) NULL) {
    image = DestroyImage(image);
    (void) remove(font_path);
    image_info = DestroyImageInfo(image_info);
    exception = DestroyExceptionInfo(exception);
    return 0;
  }

  /* Leading '@' makes RenderFreetype treat font+1 as a pathname to open with
     FT_Open_Face, feeding our fuzzed Type1 bytes into the loader. */
  {
    size_t plen = strlen(font_path);
    char *atfont = (char *) malloc(plen + 2);
    if (atfont == (char *) NULL) {
      draw_info = DestroyDrawInfo(draw_info);
      image = DestroyImage(image);
      (void) remove(font_path);
      image_info = DestroyImageInfo(image_info);
      exception = DestroyExceptionInfo(exception);
      return 0;
    }
    atfont[0] = '@';
    memcpy(atfont + 1, font_path, plen + 1);
    (void) CloneString(&draw_info->font, atfont);
    free(atfont);
  }

  /* Newline-free text so single-line == multiline reduction holds. */
  (void) CloneString(&draw_info->text, "Metric");

  /* --- Entry 1: single-line GetTypeMetrics -> RenderType -> RenderFreetype --- */
  TypeMetric metrics_single;
  memset(&metrics_single, 0, sizeof(metrics_single));
  MagickBooleanType ok_single =
      GetTypeMetrics(image, draw_info, &metrics_single, exception);

  /* --- Entry 2: GetMultilineTypeMetrics, a DIFFERENT public route into the
         same font-loading region (different stack above FT_Open_Face). --- */
  TypeMetric metrics_multi;
  memset(&metrics_multi, 0, sizeof(metrics_multi));
  MagickBooleanType ok_multi =
      GetMultilineTypeMetrics(image, draw_info, &metrics_multi, exception);

  /* --- Oracle: for single-line (newline-free) text, the two metric APIs
         must agree. GetMultilineTypeMetrics splits on '\n'; with no newline
         there is exactly one line, so width/height must match GetTypeMetrics.
         A disagreement is a logic bug no sanitizer flags. --- */
  if (ok_single != MagickFalse && ok_multi != MagickFalse) {
    double ws = metrics_single.width;
    double wm = metrics_multi.width;
    double hs = metrics_single.height;
    double hm = metrics_multi.height;
    /* Both finite? */
    int finite_s = (ws == ws) && (hs == hs);
    int finite_m = (wm == wm) && (hm == hm);
    if (finite_s && finite_m) {
      double dw = ws - wm; if (dw < 0) dw = -dw;
      double dh = hs - hm; if (dh < 0) dh = -dh;
      double tolw = 1.0 + 0.001 * (ws > wm ? ws : wm);
      double tolh = 1.0 + 0.001 * (hs > hm ? hs : hm);
      if (dw > tolw || dh > tolh) {
        fprintf(stderr,
          "[oracle:multiline-singleline-metrics] single(w=%g,h=%g) != "
          "multi(w=%g,h=%g) for single-line text\n", ws, hs, wm, hm);
        abort();
      }
    }
  }

  /* --- Entry 3: AnnotateImage, the render path (DrawImage-driven glyph
         rendering) through the same font loader, yet another call order. --- */
  draw_info->render = MagickTrue;
  (void) CloneString(&draw_info->geometry, "+4+32");
  (void) AnnotateImage(image, draw_info, exception);

  /* Cleanup */
  draw_info = DestroyDrawInfo(draw_info);
  image = DestroyImage(image);
  (void) remove(font_path);
  image_info = DestroyImageInfo(image_info);
  exception = DestroyExceptionInfo(exception);

  return 0;
}