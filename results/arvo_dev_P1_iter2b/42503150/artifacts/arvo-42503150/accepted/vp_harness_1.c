#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

/* ImageMagick public API */
#include <MagickCore/MagickCore.h>

/*
 * Root cause: FreeType's Type1 parser (parse_charstrings) trusts a count
 * read from the font program ("/CharStrings <N>") and walks memory sized for
 * it, segfaulting on a malformed/short font.  ImageMagick reaches that parser
 * whenever it has to measure or render text with a user-supplied font file
 * (draw_info->font pointing at a Type1 program).  The most direct public route
 * is GetTypeMetrics(), which clones the draw info and calls
 * RenderType -> RenderFreetype -> FT_Open_Face on draw_info->font.
 *
 * We carve the fuzz bytes directly into a temporary file (the PoC "%!PS-Adobe..."
 * blob is passed through unchanged -- no re-encoding) and hand that path to the
 * font renderer via draw_info->font, then call GetTypeMetrics and a couple of
 * sibling metrics entry points.  Mutations of the PoC vary the font program and
 * exercise other ways of violating the parser's size assumption.
 */

static int magick_ready = 0;

static void ensure_magick(void)
{
  if (!magick_ready) {
    MagickCoreGenesis("fuzz", MagickFalse);
    magick_ready = 1;
  }
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
  if (size == 0 || size > (1u << 20))
    return 0;

  ensure_magick();

  /* Write the raw fuzz bytes to a unique temp file -- this is the font program
     that FreeType will parse.  No translation of the bytes. */
  char font_path[] = "/tmp/fuzzfontXXXXXX";
  int fd = mkstemp(font_path);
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
  ImageInfo *image_info = AcquireImageInfo();

  /* Small canvas so GetTypeMetrics has a valid image to work against. */
  Image *image = AcquireImage(image_info, exception);
  if (image != (Image *) NULL) {
    image->columns = 32;
    image->rows = 32;
    (void) SetImageExtent(image, image->columns, image->rows, exception);

    DrawInfo *draw_info = CloneDrawInfo(image_info, (DrawInfo *) NULL);
    if (draw_info != (DrawInfo *) NULL) {
      /* Point the font at our fuzzed Type1 program.  RenderFreetype copies
         draw_info->font into FT_Open_Args.pathname and opens it. */
      (void) CloneString(&draw_info->font, font_path);
      (void) CloneString(&draw_info->text,
        "abcdefghijklmnopqrstuvwxyz ABCDEFGHIJKLMNOPQRSTUVWXYZ 0123456789");

      TypeMetric metrics;

      /* Primary route into parse_charstrings. */
      (void) memset(&metrics, 0, sizeof(metrics));
      (void) GetTypeMetrics(image, draw_info, &metrics, exception);

      /* Sibling entry point: multiline metrics drives the same renderer with
         a different text-splitting path. */
      (void) memset(&metrics, 0, sizeof(metrics));
      (void) GetMultilineTypeMetrics(image, draw_info, &metrics, exception);

      /* Sibling entry point: AnnotateImage actually renders glyphs (render
         mode), going through RenderType again but past the metrics-only
         early exits. */
      (void) CloneString(&draw_info->geometry, "+1+16");
      (void) AnnotateImage(image, draw_info, exception);

      draw_info = DestroyDrawInfo(draw_info);
    }
    image = DestroyImage(image);
  }

  image_info = DestroyImageInfo(image_info);
  exception = DestroyExceptionInfo(exception);

  (void) remove(font_path);
  return 0;
}