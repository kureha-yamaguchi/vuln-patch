#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include <MagickCore/MagickCore.h>

/*
 * Root cause under study: the Type1 font parser (parse_charstrings /
 * t1_load_keyword / parse_dict, reached via FT_Open_Face) dereferences
 * attacker-controlled sizes taken straight from "/Private/CharStrings N"
 * headers without validating them. The PoC is a 43-byte Type1 font fed
 * as the drawing font.
 *
 * Accepted harnesses reach this region through GetTypeMetrics /
 * AnnotateImage / DrawGetTypeMetrics using an in-memory draw_info->font.
 * This harness opens a DIFFERENT route: it materialises the fuzzed bytes
 * as an on-disk Type1 font file (the '@'-prefixed / pathname branch of
 * RenderFreetype's FT_OPEN_PATHNAME handling) and drives it through
 *   (1) DrawImage on an MVG "text" primitive  -> RenderMVGContent ->
 *       GetTypeMetrics -> RenderType -> RenderFreetype -> FT_Open_Face
 *   (2) GetMultilineTypeMetrics               -> RenderType -> ...
 * neither of which any accepted harness exercises against a real font
 * file. The same parser state is driven along these paths before/around
 * the anchored metric call.
 */

static int initialized = 0;

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
  if (size == 0 || size > (1u << 20))
    return 0;

  if (!initialized)
    {
      MagickCoreGenesis((char *) NULL, MagickFalse);
      initialized = 1;
    }

  /* Write the fuzzed font bytes to a temporary file so that the Type1
     face is opened via FT_OPEN_PATHNAME (the pathname branch), a route
     distinct from the in-memory font strings used by other harnesses. */
  char fontpath[] = "/tmp/t1fuzzXXXXXX";
  int fd = mkstemp(fontpath);
  if (fd < 0)
    return 0;

  {
    size_t off = 0;
    while (off < size)
      {
        ssize_t w = write(fd, data + off, size - off);
        if (w <= 0)
          break;
        off += (size_t) w;
      }
  }
  close(fd);

  ExceptionInfo *exception = AcquireExceptionInfo();
  ImageInfo *image_info = AcquireImageInfo();
  if (image_info == (ImageInfo *) NULL)
    {
      (void) remove(fontpath);
      exception = DestroyExceptionInfo(exception);
      return 0;
    }

  /* Small canvas to render onto. */
  Image *image = AcquireImage(image_info, exception);
  if (image == (Image *) NULL)
    {
      image_info = DestroyImageInfo(image_info);
      (void) remove(fontpath);
      exception = DestroyExceptionInfo(exception);
      return 0;
    }
  image->columns = 64;
  image->rows = 32;
  if (SetImageExtent(image, image->columns, image->rows, exception) ==
      MagickFalse)
    {
      image = DestroyImage(image);
      image_info = DestroyImageInfo(image_info);
      (void) remove(fontpath);
      exception = DestroyExceptionInfo(exception);
      return 0;
    }

  DrawInfo *draw_info = CloneDrawInfo(image_info, (DrawInfo *) NULL);
  if (draw_info == (DrawInfo *) NULL)
    {
      image = DestroyImage(image);
      image_info = DestroyImageInfo(image_info);
      (void) remove(fontpath);
      exception = DestroyExceptionInfo(exception);
      return 0;
    }

  /* Point the drawing font at the on-disk fuzzed Type1 font. This makes
     RenderFreetype take args.pathname = draw_info->font, reaching
     FT_Open_Face -> T1_Face_Init -> parse_charstrings. */
  (void) CloneString(&draw_info->font, fontpath);
  (void) CloneString(&draw_info->text, "Ag");
  draw_info->pointsize = 12.0;

  /* Route 1: multiline metric query -> RenderType -> RenderFreetype.
     This is GetMultilineTypeMetrics, an entry point no accepted harness
     drives with a real file-backed font. */
  {
    TypeMetric metrics;
    (void) memset(&metrics, 0, sizeof(metrics));
    (void) GetMultilineTypeMetrics(image, draw_info, &metrics, exception);
  }

  /* Route 2: single-line metrics via GetTypeMetrics for a cross-check. */
  {
    TypeMetric metrics;
    (void) memset(&metrics, 0, sizeof(metrics));
    (void) GetTypeMetrics(image, draw_info, &metrics, exception);
  }

  /* Route 3: drive the SAME font through DrawImage on an MVG "text"
     primitive. This enters RenderMVGContent -> GetTypeMetrics ->
     RenderType -> RenderFreetype along a path distinct from the direct
     metric calls above. The MVG string references the same on-disk
     Type1 font file. */
  {
    DrawInfo *mvg_info = CloneDrawInfo(image_info, (DrawInfo *) NULL);
    if (mvg_info != (DrawInfo *) NULL)
      {
        char primitive[2048];
        (void) CloneString(&mvg_info->font, fontpath);
        (void) snprintf(primitive, sizeof(primitive),
          "push graphic-context\n"
          " font '%s'\n"
          " font-size 12\n"
          " text 2,16 'Ag'\n"
          "pop graphic-context",
          fontpath);
        (void) CloneString(&mvg_info->primitive, primitive);
        (void) DrawImage(image, mvg_info, exception);
        mvg_info = DestroyDrawInfo(mvg_info);
      }
  }

  draw_info = DestroyDrawInfo(draw_info);
  image = DestroyImage(image);
  image_info = DestroyImageInfo(image_info);
  (void) remove(fontpath);
  exception = DestroyExceptionInfo(exception);
  return 0;
}