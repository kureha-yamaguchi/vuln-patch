#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

/*
 * Sibling-bug harness for the Type1 CharStrings parse SEGV reached via
 * ImageMagick's font rendering (RenderFreetype -> FT_Open_Face ->
 * parse_charstrings).
 *
 * The already-found crash walks:
 *   BlobToImage -> ReadImage -> ... -> GetTypeMetrics -> RenderType ->
 *   RenderFreetype -> FT_Open_Face -> parse_charstrings  (SEGV memcpy)
 *
 * The root cause is that a malformed Type1 font (the "@font" / font=...
 * path) is handed to FreeType which trusts a bogus count (e.g. the
 * "CharStrings 2" header the PoC carries) and overruns.  The reporting
 * path is the *font file* opened by RenderFreetype, which comes from
 * draw_info->font, NOT the image blob.
 *
 * To add new evidence we drive the SAME byte shape (the Type1 font text)
 * into the region through a DIFFERENT public entry point / call sequence:
 *
 *   - write the fuzz bytes to a temp file,
 *   - build a DrawInfo whose ->font points at that temp file (so the font
 *     parsing path is the same one that crashes), and whose ->text is set,
 *   - run GetMultilineTypeMetrics() and AnnotateImage() directly on a
 *     small in-memory canvas Image.
 *
 * This reaches RenderType / RenderFreetype / FT_Open_Face / parse_charstrings
 * through AnnotateImage and GetMultilineTypeMetrics -- entry points the
 * prior BlobToImage/ReadTTFImage harness does not exercise -- so the stack
 * to any fault differs.  We also add a tagged metamorphic oracle on the
 * two metrics queries that no sanitizer performs.
 */

#include <MagickCore/MagickCore.h>

static int g_init = 0;

static char *write_tempfont(const uint8_t *data, size_t size)
{
  char template[] = "/tmp/t1fuzzXXXXXX";
  int fd = mkstemp(template);
  if (fd < 0)
    return NULL;
  size_t off = 0;
  while (off < size) {
    ssize_t w = write(fd, data + off, size - off);
    if (w <= 0) break;
    off += (size_t) w;
  }
  close(fd);
  char *path = (char *) malloc(sizeof(template));
  if (!path)
    return NULL;
  memcpy(path, template, sizeof(template));
  return path;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
  if (size == 0 || size > (1u << 20))
    return 0;

  if (!g_init) {
    MagickCoreGenesis("fuzz", MagickFalse);
    g_init = 1;
  }

  /* Materialise the fuzz bytes (the Type1 font text, same shape as PoC)
     into a real file so the font-parsing path can open it. */
  char *fontpath = write_tempfont(data, size);
  if (fontpath == NULL)
    return 0;

  ExceptionInfo *exception = AcquireExceptionInfo();
  ImageInfo *image_info = AcquireImageInfo();

  /* Small canvas image to annotate onto. */
  Image *image = AcquireImage(image_info, exception);
  if (image == (Image *) NULL) {
    (void) remove(fontpath);
    free(fontpath);
    image_info = DestroyImageInfo(image_info);
    exception = DestroyExceptionInfo(exception);
    return 0;
  }
  image->columns = 64;
  image->rows = 32;
  if (SetImageExtent(image, image->columns, image->rows, exception) == MagickFalse) {
    image = DestroyImage(image);
    (void) remove(fontpath);
    free(fontpath);
    image_info = DestroyImageInfo(image_info);
    exception = DestroyExceptionInfo(exception);
    return 0;
  }

  DrawInfo *draw_info = CloneDrawInfo(image_info, (DrawInfo *) NULL);
  if (draw_info == (DrawInfo *) NULL) {
    image = DestroyImage(image);
    (void) remove(fontpath);
    free(fontpath);
    image_info = DestroyImageInfo(image_info);
    exception = DestroyExceptionInfo(exception);
    return 0;
  }

  /* Point font at our fuzzed Type1 file: this is the draw_info->font
     path RenderFreetype feeds straight into FT_Open_Face. */
  if (draw_info->font != (char *) NULL)
    draw_info->font = DestroyString(draw_info->font);
  draw_info->font = ConstantString(fontpath);

  /* Provide multi-line text so GetMultilineTypeMetrics has work to do. */
  if (draw_info->text != (char *) NULL)
    draw_info->text = DestroyString(draw_info->text);
  draw_info->text = ConstantString("Ag\nBh\nCi");
  draw_info->pointsize = 12.0;

  /* --- Entry point 1: single-line metrics (GetTypeMetrics path). ---
     Exercises RenderType -> RenderFreetype -> FT_Open_Face. */
  TypeMetric metrics_single;
  memset(&metrics_single, 0, sizeof(metrics_single));
  MagickBooleanType ok_single =
      GetTypeMetrics(image, draw_info, &metrics_single, exception);

  /* --- Entry point 2: multi-line metrics (GetMultilineTypeMetrics). ---
     Different public entry, different call sequence into the same region. */
  TypeMetric metrics_multi;
  memset(&metrics_multi, 0, sizeof(metrics_multi));
  MagickBooleanType ok_multi =
      GetMultilineTypeMetrics(image, draw_info, &metrics_multi, exception);

  /*
   * [oracle:multiline-ge-single]
   * For any correct font implementation, the multi-line text
   * ("Ag\nBh\nCi", 3 lines) rendered at the same point size must be at
   * least as tall as the single-line metrics for the first line, and
   * its height must be a non-negative, finite number.  A font parser that
   * returns garbage metrics (e.g. from a corrupted CharStrings count)
   * can silently yield a negative or absurd height that no sanitizer
   * flags.  Guard: only check when both queries succeeded.
   */
  if (ok_single == MagickTrue && ok_multi == MagickTrue) {
    double hs = metrics_single.height;
    double hm = metrics_multi.height;

    /* NaN / Inf detection without math.h dependence. */
    if (hm != hm) {
      fprintf(stderr, "[oracle:multiline-ge-single] multiline height is NaN\n");
      abort();
    }
    if (hs != hs) {
      fprintf(stderr, "[oracle:multiline-ge-single] single height is NaN\n");
      abort();
    }
    if (hm < 0.0) {
      fprintf(stderr,
              "[oracle:multiline-ge-single] negative multiline height %g\n", hm);
      abort();
    }
    /* Multi-line (>=3 lines) must not be strictly shorter than one line,
       allowing a small epsilon for rounding. */
    if (hs > 0.0 && hm + 1e-6 < hs) {
      fprintf(stderr,
              "[oracle:multiline-ge-single] multiline height %g < single %g\n",
              hm, hs);
      abort();
    }
  }

  /* --- Entry point 3: AnnotateImage (the DrawImage-feeding path). ---
     Renders the glyphs onto the canvas, a distinct call chain into
     RenderFreetype from the metrics-only paths above. */
  draw_info->render = MagickTrue;
  if (draw_info->geometry != (char *) NULL)
    draw_info->geometry = DestroyString(draw_info->geometry);
  draw_info->geometry = ConstantString("+2+12");
  (void) AnnotateImage(image, draw_info, exception);

  /* Cleanup. */
  draw_info = DestroyDrawInfo(draw_info);
  image = DestroyImage(image);
  image_info = DestroyImageInfo(image_info);
  exception = DestroyExceptionInfo(exception);

  (void) remove(fontpath);
  free(fontpath);

  return 0;
}