#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include <MagickCore/MagickCore.h>

/*
 * Root cause: FreeType's Type 1 parser (parse_charstrings / t1_load_keyword /
 * parse_dict) trusts the "/CharStrings <count>" value and other dict-driven
 * sizes in a malformed .pfa/.pfb font, leading to a SEGV while the font is
 * being opened by FT_Open_Face.  ImageMagick reaches that code whenever it has
 * to render/measure text with a user-supplied font (draw_info->font).
 *
 * The recorded PoC is exactly such a Type 1 font blob (43 bytes, begins with
 * "%!PS-AdobeFont ... /Private/CharStrings 2 ...").  The reference xz harness
 * passes (data,size) verbatim as the payload; we keep that mapping: the raw
 * bytes become the font file, with no re-encoding or length prefix.
 *
 * To reach parse_charstrings we must make ImageMagick open this blob as a
 * font.  draw_info->font is treated as a pathname, so we spill the fuzzed
 * bytes to a temp file and point the font at it.  Then we drive several public
 * sibling entry points that all funnel into RenderFreetype -> FT_Open_Face:
 *   - GetTypeMetrics          (the exact crashing path)
 *   - GetMultilineTypeMetrics (sibling metrics route)
 *   - AnnotateImage           (render route, hits DrawImage -> GetTypeMetrics)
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

  /* Spill the fuzzed font bytes to a temp file verbatim (no re-encoding). */
  char fontpath[] = "/tmp/fuzzfontXXXXXX";
  int fd = mkstemp(fontpath);
  if (fd < 0)
    return 0;
  {
    size_t off = 0;
    while (off < size) {
      ssize_t w = write(fd, data + off, size - off);
      if (w <= 0)
        break;
      off += (size_t) w;
    }
  }
  close(fd);

  ExceptionInfo *exception = AcquireExceptionInfo();

  ImageInfo *image_info = AcquireImageInfo();
  /* Create a small canvas to annotate onto. */
  Image *image = AcquireImage(image_info, exception);
  if (image == (Image *) NULL) {
    (void) unlink(fontpath);
    image_info = DestroyImageInfo(image_info);
    exception = DestroyExceptionInfo(exception);
    return 0;
  }
  image->columns = 64;
  image->rows = 32;
  if (SetImageExtent(image, image->columns, image->rows, exception) == MagickFalse) {
    image = DestroyImage(image);
    (void) unlink(fontpath);
    image_info = DestroyImageInfo(image_info);
    exception = DestroyExceptionInfo(exception);
    return 0;
  }
  (void) SetImageBackgroundColor(image, exception);

  DrawInfo *draw_info = CloneDrawInfo(image_info, (DrawInfo *) NULL);
  if (draw_info != (DrawInfo *) NULL) {
    /* Point the renderer at our fuzzed font file. */
    (void) CloneString(&draw_info->font, fontpath);
    (void) CloneString(&draw_info->text, "Ag!");

    TypeMetric metrics;

    /* 1) The exact crashing path: GetTypeMetrics -> RenderType ->
     *    RenderFreetype -> FT_Open_Face -> ... -> parse_charstrings. */
    memset(&metrics, 0, sizeof(metrics));
    (void) GetTypeMetrics(image, draw_info, &metrics, exception);

    /* 2) Sibling metrics route that drives the same font open. */
    memset(&metrics, 0, sizeof(metrics));
    (void) GetMultilineTypeMetrics(image, draw_info, &metrics, exception);

    /* 3) Render route: AnnotateImage -> ... -> RenderFreetype. */
    (void) CloneString(&draw_info->geometry, "+4+16");
    (void) AnnotateImage(image, draw_info, exception);

    draw_info = DestroyDrawInfo(draw_info);
  }

  image = DestroyImage(image);
  (void) unlink(fontpath);
  image_info = DestroyImageInfo(image_info);
  exception = DestroyExceptionInfo(exception);

  return 0;
}