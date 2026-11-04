#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

/*
 * Variant-analysis harness for the Type1 CharStrings SEGV reached through
 * ImageMagick's font-rendering path (parse_charstrings -> ... -> GetTypeMetrics).
 *
 * The already-walked path for this set is:
 *     BlobToImage(TTF/Type1 blob) -> ReadImage -> DrawImage/RenderMVGContent
 *         -> GetTypeMetrics -> RenderType -> RenderFreetype -> FT_Open_Face
 *         -> ... -> parse_charstrings  (SEGV in __asan_memcpy)
 *
 * To add NEW evidence we do NOT re-walk that call sequence. Instead we:
 *   1) Write the fuzzed Type1/PostScript font bytes to a temp file and route
 *      them through a DIFFERENT public entry point: we build a DrawInfo that
 *      names the font directly (draw_info->font = "@<path>") and call the
 *      metrics-measuring APIs GetTypeMetrics / GetMultilineTypeMetrics /
 *      AnnotateImage directly, rather than going via the MVG "text" command
 *      parsed out of ReadTTFImage.  This reaches RenderType / RenderFreetype /
 *      T1_Open_Face / parse_charstrings along a stack whose upper frames differ
 *      from the recorded path (no RenderMVGContent, no coders/ttf.c).
 *
 *   2) We add a metamorphic oracle around GetTypeMetrics vs
 *      GetMultilineTypeMetrics: for a single-line text with no embedded
 *      newline, the multiline metrics must agree with the single-line metrics
 *      on the core quantities (any correct implementation measures the same
 *      glyph run identically).  A disagreement that is not explained by the
 *      library rejecting the font is reported as [oracle:metrics-agree].
 *
 * The main-input byte mapping is preserved: the raw (data,size) bytes become
 * the font file, exactly as the reference path feeds the blob to the parser.
 */

#include <MagickCore/MagickCore.h>

static int wrote_fd_tmp(const uint8_t *data, size_t size, char *path_out,
                        size_t path_cap)
{
  char tmpl[] = "/tmp/t1fontXXXXXX";
  int fd = mkstemp(tmpl);
  if (fd < 0)
    return -1;
  size_t off = 0;
  while (off < size) {
    ssize_t n = write(fd, data + off, size - off);
    if (n <= 0)
      break;
    off += (size_t) n;
  }
  close(fd);
  if (off != size) {
    remove(tmpl);
    return -1;
  }
  if (strlen(tmpl) + 1 > path_cap) {
    remove(tmpl);
    return -1;
  }
  memcpy(path_out, tmpl, strlen(tmpl) + 1);
  return 0;
}

static int initialized = 0;

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
  if (size == 0 || size > (1u << 20))
    return 0;

  if (!initialized) {
    MagickCoreGenesis("fuzz", MagickFalse);
    initialized = 1;
  }

  char font_path[64];
  if (wrote_fd_tmp(data, size, font_path, sizeof(font_path)) != 0)
    return 0;

  /* font argument for DrawInfo: '@<path>' selects the file directly. */
  char font_arg[80];
  font_arg[0] = '@';
  memcpy(font_arg + 1, font_path, strlen(font_path) + 1);

  ExceptionInfo *exception = AcquireExceptionInfo();

  ImageInfo *image_info = AcquireImageInfo();

  /* A small canvas to measure/annotate against. */
  Image *image = AcquireImage(image_info, exception);
  if (image == (Image *) NULL) {
    image_info = DestroyImageInfo(image_info);
    exception = DestroyExceptionInfo(exception);
    remove(font_path);
    return 0;
  }
  image->columns = 64;
  image->rows = 32;
  if (SetImageExtent(image, image->columns, image->rows, exception) ==
      MagickFalse) {
    image = DestroyImage(image);
    image_info = DestroyImageInfo(image_info);
    exception = DestroyExceptionInfo(exception);
    remove(font_path);
    return 0;
  }
  (void) SetImageBackgroundColor(image, exception);

  DrawInfo *draw_info = CloneDrawInfo(image_info, (DrawInfo *) NULL);
  if (draw_info == (DrawInfo *) NULL) {
    image = DestroyImage(image);
    image_info = DestroyImageInfo(image_info);
    exception = DestroyExceptionInfo(exception);
    remove(font_path);
    return 0;
  }

  /* Point the renderer at the fuzzed font file directly. */
  (void) CloneString(&draw_info->font, font_arg);
  (void) CloneString(&draw_info->text, "Aq");
  draw_info->pointsize = 12.0;

  /*
   * Entry point #1: GetTypeMetrics.
   * Stack: GetTypeMetrics -> RenderType -> RenderFreetype -> FT_Open_Face
   *        -> T1_Face_Init -> T1_Open_Face -> parse_dict -> t1_load_keyword
   *        -> parse_charstrings.
   * This is the crash region but reached WITHOUT RenderMVGContent/ReadTTFImage
   * above it, so the upper frames differ from the already-found path.
   */
  TypeMetric single;
  (void) memset(&single, 0, sizeof(single));
  MagickBooleanType s1 = GetTypeMetrics(image, draw_info, &single, exception);

  /*
   * Entry point #2: GetMultilineTypeMetrics on the SAME single-line text.
   * Different internal routing (splits on '\n', loops GetTypeMetrics).
   */
  TypeMetric multi;
  (void) memset(&multi, 0, sizeof(multi));
  MagickBooleanType s2 =
      GetMultilineTypeMetrics(image, draw_info, &multi, exception);

  /*
   * Metamorphic oracle: when both calls succeed on a text with no embedded
   * newline, the multiline measurement must reduce to the single-line one.
   * Any correct implementation measures the identical glyph run identically.
   * Guard: only fire when both succeeded (library didn't reject the font).
   */
  if (s1 != MagickFalse && s2 != MagickFalse) {
    double dw = single.width - multi.width;
    double da = single.ascent - multi.ascent;
    double dd = single.descent - multi.descent;
    if (dw < 0) dw = -dw;
    if (da < 0) da = -da;
    if (dd < 0) dd = -dd;
    /* Allow tiny rounding noise; require genuine divergence. */
    const double eps = 1.0;
    if (dw > eps || da > eps || dd > eps) {
      fprintf(stderr,
              "[oracle:metrics-agree] single(w=%g,a=%g,d=%g) != "
              "multi(w=%g,a=%g,d=%g) for single-line text\n",
              single.width, single.ascent, single.descent,
              multi.width, multi.ascent, multi.descent);
      abort();
    }
  }

  /*
   * Entry point #3: AnnotateImage, which renders (not just measures) through
   * the same RenderType/RenderFreetype path with render=MagickTrue, exercising
   * the glyph-outline tracing side of the parsed Type1 font.
   */
  draw_info->render = MagickTrue;
  (void) CloneString(&draw_info->geometry, "+2+16");
  (void) AnnotateImage(image, draw_info, exception);

  draw_info = DestroyDrawInfo(draw_info);
  image = DestroyImage(image);
  image_info = DestroyImageInfo(image_info);
  exception = DestroyExceptionInfo(exception);
  remove(font_path);
  return 0;
}