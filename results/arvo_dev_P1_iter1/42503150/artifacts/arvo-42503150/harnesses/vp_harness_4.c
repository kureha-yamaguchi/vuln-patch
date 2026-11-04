#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include <MagickCore/MagickCore.h>

/*
 * Root cause: a Type1 font blob with a CharStrings count that lies about the
 * actual number of entries drives parse_charstrings() in FreeType to memcpy
 * past the end of the parser buffer.  The disclosed PoC reaches this through
 * BlobToImage() -> ReadTTFImage -> DrawImage -> GetTypeMetrics -> RenderType
 * -> RenderFreetype -> FT_Open_Face.
 *
 * This set already walked that exact BlobToImage/DrawImage path.  To add new
 * evidence about what the (not-yet-written) fix must generalise over, this
 * harness routes the SAME byte shape (a crafted "font file") into the region
 * through a DIFFERENT public entry point: we write the fuzzed bytes to a real
 * temporary file and point draw_info->font at it, then exercise
 *
 *      GetTypeMetrics()        (measurement-only path)
 *      GetMultilineTypeMetrics (multi-line variant)
 *      AnnotateImage()         (actual render path)
 *
 * All three funnel into RenderType -> RenderFreetype -> FT_Open_Face with the
 * font loaded straight from our file, so the stack to parse_charstrings differs
 * from the BlobToImage/ReadTTFImage route the set already covered.
 *
 * Additionally we add a metamorphic oracle that no sanitizer performs:
 * GetTypeMetrics and GetMultilineTypeMetrics must agree on the metrics of a
 * single-line string.  A fix that merely papers over the crash but corrupts
 * metrics (returns garbage on a malformed font instead of failing cleanly)
 * would be caught by the [oracle:metrics_agree] check.
 */

static int initialized = 0;

static void ensure_init(void)
{
  if (!initialized) {
    MagickCoreGenesis("fuzz", MagickFalse);
    initialized = 1;
  }
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
  if (size < 4 || size > (1u << 20))
    return 0;

  ensure_init();

  /* Write the fuzzed bytes verbatim to a temp file — this is the "font". */
  char fontpath[] = "/tmp/fuzz_t1_XXXXXX";
  int fd = mkstemp(fontpath);
  if (fd < 0)
    return 0;
  {
    size_t off = 0;
    while (off < size) {
      ssize_t w = write(fd, data + off, size - off);
      if (w <= 0) break;
      off += (size_t) w;
    }
  }
  close(fd);

  ExceptionInfo *exception = AcquireExceptionInfo();

  /* A small canvas to render onto / measure against. */
  ImageInfo *image_info = AcquireImageInfo();
  Image *image = AcquireImage(image_info, exception);
  if (image == (Image *) NULL) {
    (void) remove(fontpath);
    image_info = DestroyImageInfo(image_info);
    exception = DestroyExceptionInfo(exception);
    return 0;
  }
  image->columns = 64;
  image->rows = 32;
  if (SetImageExtent(image, image->columns, image->rows, exception) == MagickFalse) {
    (void) remove(fontpath);
    image = DestroyImage(image);
    image_info = DestroyImageInfo(image_info);
    exception = DestroyExceptionInfo(exception);
    return 0;
  }

  /* Build a draw_info whose font points straight at our crafted file.
     This is the key divergence: the font bytes enter FreeType via the font
     path, not via ReadTTFImage's embedded blob route. */
  DrawInfo *draw_info = CloneDrawInfo(image_info, (DrawInfo *) NULL);
  if (draw_info != (DrawInfo *) NULL) {
    if (draw_info->font != (char *) NULL)
      draw_info->font = DestroyString(draw_info->font);
    draw_info->font = ConstantString(fontpath);

    if (draw_info->text != (char *) NULL)
      draw_info->text = DestroyString(draw_info->text);
    draw_info->text = ConstantString("Ag");

    /* --- Path 1: measurement only (RenderType -> RenderFreetype) --- */
    TypeMetric m1;
    (void) memset(&m1, 0, sizeof(m1));
    MagickBooleanType s1 = GetTypeMetrics(image, draw_info, &m1, exception);

    /* --- Path 2: multi-line variant --- */
    TypeMetric m2;
    (void) memset(&m2, 0, sizeof(m2));
    MagickBooleanType s2 = GetMultilineTypeMetrics(image, draw_info, &m2, exception);

    /* --- Metamorphic oracle --------------------------------------------
       For a single-line string, GetTypeMetrics and GetMultilineTypeMetrics
       should both succeed or both fail, and when both succeed their reported
       width must be identical (multiline on one line == single line).
       Any correct implementation satisfies this; a fix that silently returns
       inconsistent metrics on a malformed font would violate it. */
    if (s1 == MagickTrue && s2 == MagickTrue) {
      double w1 = m1.width;
      double w2 = m2.width;
      double diff = w1 - w2;
      if (diff < 0) diff = -diff;
      /* Only flag genuinely finite, meaningfully different widths. */
      if (w1 == w1 && w2 == w2 /* not NaN */ &&
          diff > 1.0 && diff > 0.01 * (w1 > w2 ? w1 : w2)) {
        fprintf(stderr,
          "[oracle:metrics_agree] single-line width disagreement: "
          "GetTypeMetrics=%g GetMultilineTypeMetrics=%g\n", w1, w2);
        abort();
      }
    }

    /* --- Path 3: actual render path (RenderFreetype -> raster) --- */
    draw_info->render = MagickTrue;
    (void) AnnotateImage(image, draw_info, exception);

    draw_info = DestroyDrawInfo(draw_info);
  }

  (void) remove(fontpath);
  image = DestroyImage(image);
  image_info = DestroyImageInfo(image_info);
  exception = DestroyExceptionInfo(exception);
  return 0;
}