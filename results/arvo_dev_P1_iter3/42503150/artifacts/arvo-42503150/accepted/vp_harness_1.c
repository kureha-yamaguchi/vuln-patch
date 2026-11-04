#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include "MagickCore/MagickCore.h"

/*
 * H2: drive the Type1 font PoC bytes into parse_charstrings through
 * GetMultilineTypeMetrics(image, draw_info, &metrics, exception).
 *
 * Route: the fuzz bytes ARE the Type1 font. We write them to a temp file and
 * point draw_info->font at that path (RenderFreetype opens draw_info->font via
 * FT_Open_Face -> T1_Face_Init -> parse_dict -> parse_charstrings). The PoC is
 * a Type1 font declaring '/CharStrings N' with N bigger than the actual data,
 * so parse_charstrings scans past the buffer. GetMultilineTypeMetrics reaches
 * the same unchecked-count code along the multiline-metrics path, which the
 * CharStrings-count fix may not have hardened.
 *
 * The (data,size) bytes map straight through to the font contents - no
 * re-encoding - so the recorded PoC remains a valid seed.
 */

static int g_inited = 0;

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
  if (size == 0)
    return 0;
  if (size > (1u << 20))          /* keep temp-file work bounded */
    return 0;

  if (g_inited == 0)
    {
      MagickCoreGenesis("fuzz", MagickFalse);
      g_inited = 1;
    }

  /* Write the fuzz bytes verbatim as a font file on disk. */
  char fontpath[] = "/tmp/fuzz_t1_XXXXXX";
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

  /* A small canvas is enough; GetMultilineTypeMetrics only needs a valid
     image + draw_info to drive the FreeType open/parse path. */
  ImageInfo *image_info = AcquireImageInfo();
  Image *image = AcquireImage(image_info, exception);
  if (image != (Image *) NULL)
    {
      image->columns = 16;
      image->rows = 16;

      DrawInfo *draw_info = CloneDrawInfo(image_info, (DrawInfo *) NULL);
      if (draw_info != (DrawInfo *) NULL)
        {
          /* Point the font at our carved Type1 bytes. */
          if (draw_info->font != (char *) NULL)
            draw_info->font = DestroyString(draw_info->font);
          draw_info->font = ConstantString(fontpath);

          /* GetTypeMetrics asserts draw_info->text != NULL; multiline path
             iterates over newline-separated text, giving the same font the
             metrics-only render path. Use a couple of lines so the multiline
             machinery actually runs. */
          if (draw_info->text != (char *) NULL)
            draw_info->text = DestroyString(draw_info->text);
          draw_info->text = ConstantString("Ab\nCd\nEf");

          draw_info->pointsize = 12.0;

          TypeMetric metrics;
          memset(&metrics, 0, sizeof(metrics));

          (void) GetMultilineTypeMetrics(image, draw_info, &metrics, exception);

          draw_info = DestroyDrawInfo(draw_info);
        }
      image = DestroyImage(image);
    }

  image_info = DestroyImageInfo(image_info);
  exception = DestroyExceptionInfo(exception);

  (void) unlink(fontpath);

  return 0;
}