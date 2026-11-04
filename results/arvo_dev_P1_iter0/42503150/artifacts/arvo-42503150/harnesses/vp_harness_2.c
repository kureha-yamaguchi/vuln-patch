#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include <MagickCore/MagickCore.h>

/*
 * Root cause: the Type1 font parser (parse_charstrings / t1_load_keyword /
 * parse_dict) trusts attacker-controlled counts/offsets scraped from a
 * "%!PS-AdobeFont" blob when it is opened as a font by FreeType via the
 * ImageMagick annotate path. The recorded PoC reaches that code through
 *   BlobToImage -> ReadImage -> ReadTTFImage -> DrawImage -> RenderMVGContent
 *   -> GetTypeMetrics -> RenderType -> RenderFreetype -> FT_Open_Face.
 *
 * The already-found sibling set drives GetTypeMetrics/RenderMVGContent via the
 * image-read path. To add NEW evidence we open a DIFFERENT route into the same
 * under-fuzzed Type1-parse region: we hand the fuzzed bytes to the font
 * machinery through the metrics / annotation entry points
 *   GetTypeMetrics, GetMultilineTypeMetrics, AnnotateImage
 * with draw_info->font pointing at a file we wrote from the fuzz input.
 * These are public API calls that still bottom out in parse_charstrings, but
 * along call orders the image-decode harness never exercises.
 *
 * Metamorphic oracle: GetMultilineTypeMetrics on a single-line text must
 * agree with GetTypeMetrics on that same text for any correct implementation
 * (one line == multiline of one line). A disagreement that is not caused by
 * one of the two calls failing is reported as an oracle violation.
 */

static int initialized = 0;

static char *write_temp_font(const uint8_t *data, size_t size)
{
  char *path = strdup("/tmp/fuzzfontXXXXXX");
  if (path == NULL)
    return NULL;
  int fd = mkstemp(path);
  if (fd < 0) {
    free(path);
    return NULL;
  }
  size_t off = 0;
  while (off < size) {
    ssize_t w = write(fd, data + off, size - off);
    if (w <= 0)
      break;
    off += (size_t) w;
  }
  close(fd);
  return path;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
  if (size < 8)
    return 0;

  if (!initialized) {
    MagickCoreGenesis("fuzz", MagickFalse);
    initialized = 1;
  }

  char *font_path = write_temp_font(data, size);
  if (font_path == NULL)
    return 0;

  ExceptionInfo *exception = AcquireExceptionInfo();
  ImageInfo *image_info = AcquireImageInfo();

  /* Small canvas so pixel work (if any) stays cheap. */
  Image *image = AcquireImage(image_info, exception);
  if (image == (Image *) NULL) {
    image_info = DestroyImageInfo(image_info);
    exception = DestroyExceptionInfo(exception);
    unlink(font_path);
    free(font_path);
    return 0;
  }
  image->columns = 64;
  image->rows = 64;
  (void) SetImageExtent(image, image->columns, image->rows, exception);

  DrawInfo *draw_info = CloneDrawInfo(image_info, (DrawInfo *) NULL);
  if (draw_info == (DrawInfo *) NULL) {
    image = DestroyImage(image);
    image_info = DestroyImageInfo(image_info);
    exception = DestroyExceptionInfo(exception);
    unlink(font_path);
    free(font_path);
    return 0;
  }

  /* Point the font at our fuzzed Type1 blob -> FT_Open_Face -> parse_dict. */
  (void) CloneString(&draw_info->font, font_path);
  (void) CloneString(&draw_info->text, "Ag");

  /* Route 1: single-line metrics. */
  TypeMetric metrics_single;
  (void) memset(&metrics_single, 0, sizeof(metrics_single));
  MagickBooleanType ok_single =
    GetTypeMetrics(image, draw_info, &metrics_single, exception);

  /* Route 2: multiline metrics on the SAME single-line text. */
  TypeMetric metrics_multi;
  (void) memset(&metrics_multi, 0, sizeof(metrics_multi));
  MagickBooleanType ok_multi =
    GetMultilineTypeMetrics(image, draw_info, &metrics_multi, exception);

  /* Metamorphic oracle: for a single-line text both routes must agree on the
     advance width. Only check when both succeeded (library accepted input). */
  if (ok_single != MagickFalse && ok_multi != MagickFalse) {
    double a = metrics_single.width;
    double b = metrics_multi.width;
    double diff = a - b;
    if (diff < 0)
      diff = -diff;
    double scale = (a < 0 ? -a : a);
    if ((b < 0 ? -b : b) > scale)
      scale = (b < 0 ? -b : b);
    /* Tolerate tiny FP noise; a real divergence is a bug in the shared path. */
    if (diff > 1e-3 + 1e-6 * scale) {
      fprintf(stderr,
        "[oracle:metrics-singleline-multiline-mismatch] "
        "GetTypeMetrics.width=%g GetMultilineTypeMetrics.width=%g\n", a, b);
      abort();
    }
  }

  /* Route 3: actually render the annotation, exercising DrawImage path
     through the same parsed Type1 state. */
  (void) CloneString(&draw_info->geometry, "+4+20");
  (void) AnnotateImage(image, draw_info, exception);

  draw_info = DestroyDrawInfo(draw_info);
  image = DestroyImage(image);
  image_info = DestroyImageInfo(image_info);
  exception = DestroyExceptionInfo(exception);

  unlink(font_path);
  free(font_path);
  return 0;
}