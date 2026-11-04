#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include <MagickCore/MagickCore.h>

/* Write the fuzzed bytes to a temp file and return a malloc'd path, or NULL. */
static char *write_font(const uint8_t *data, size_t size)
{
  char *path = (char *) malloc(64);
  if (path == NULL)
    return NULL;
  snprintf(path, 64, "/tmp/fz_t1_%d_%p.pfa", (int) getpid(), (void *) data);
  FILE *f = fopen(path, "wb");
  if (f == NULL)
    {
      free(path);
      return NULL;
    }
  if (size != 0)
    fwrite(data, 1, size, f);
  fclose(f);
  return path;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
  static int initialized = 0;
  if (!initialized)
    {
      MagickCoreGenesis((char *) NULL, MagickFalse);
      initialized = 1;
    }

  if (size < 4 || size > (1u << 20))
    return 0;

  ExceptionInfo *exception = AcquireExceptionInfo();

  /*
    Route-in #1: write the fuzzed Type1 font to disk, then point a DrawInfo's
    font at it via the '@' prefix (RenderFreetype strips the '@' and opens the
    pathname with FT_Open_Face). Drive GetMultilineTypeMetrics -> RenderType ->
    RenderFreetype -> FT_Open_Face -> parse_charstrings on the fuzzed font.
    GetMultilineTypeMetrics is not reached by existing harnesses on this route.
  */
  char *font_path = write_font(data, size);
  if (font_path != NULL)
    {
      ImageInfo *image_info = AcquireImageInfo();
      Image *image = AcquireImage(image_info, exception);
      if (image != (Image *) NULL)
        {
          (void) SetImageExtent(image, 64, 64, exception);

          DrawInfo *draw_info = CloneDrawInfo(image_info, (DrawInfo *) NULL);
          if (draw_info != (DrawInfo *) NULL)
            {
              /* Build "@<path>" so RenderFreetype uses font_path+1. */
              size_t pl = strlen(font_path);
              char *at_font = (char *) malloc(pl + 2);
              if (at_font != NULL)
                {
                  at_font[0] = '@';
                  memcpy(at_font + 1, font_path, pl + 1);
                  if (draw_info->font != (char *) NULL)
                    (void) CloneString(&draw_info->font, at_font);
                  else
                    draw_info->font = ConstantString(at_font);
                  free(at_font);

                  if (draw_info->text != (char *) NULL)
                    (void) CloneString(&draw_info->text, "Sibling probe");
                  else
                    draw_info->text = ConstantString("Sibling probe");

                  TypeMetric metrics;
                  (void) memset(&metrics, 0, sizeof(metrics));
                  (void) GetMultilineTypeMetrics(image, draw_info, &metrics,
                    exception);

                  /* And the single-line path for good measure. */
                  TypeMetric metrics2;
                  (void) memset(&metrics2, 0, sizeof(metrics2));
                  (void) GetTypeMetrics(image, draw_info, &metrics2, exception);
                }
              draw_info = DestroyDrawInfo(draw_info);
            }
          image = DestroyImage(image);
        }
      image_info = DestroyImageInfo(image_info);
      (void) remove(font_path);
      free(font_path);
    }

  /*
    Route-in #2: feed the raw fuzzed bytes (the PoC is a Type1 PFA stream) to
    ReadInlineImage, which goes through ReadImage and the image coder stack --
    a different public entry point into ReadImage than BlobToImage used by the
    anchored harness. This lets mutations explore the TTF/Type1 coder route.
  */
  {
    /* ReadInlineImage wants a (possibly NUL-terminated) content string. */
    char *content = (char *) malloc(size + 1);
    if (content != NULL)
      {
        memcpy(content, data, size);
        content[size] = '\0';

        ImageInfo *ii = AcquireImageInfo();
        /* Hint the coder so SetImageInfo routes toward the font/ttf path. */
        Image *im = ReadInlineImage(ii, content, exception);
        if (im != (Image *) NULL)
          im = DestroyImageList(im);
        ii = DestroyImageInfo(ii);
        free(content);
      }
  }

  exception = DestroyExceptionInfo(exception);
  return 0;
}