#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include <MagickCore/MagickCore.h>

static int initialized = 0;

/* Build a Type1 PFA font container with a fuzzer-controlled CharStrings
   count token spliced in, then write it to a temp path so FreeType's
   Type1 driver parses it when FT_Open_Face is reached through the
   ImageMagick text-metrics path. */
static char *write_type1_font(const uint8_t *data, size_t size)
{
  /* carve a declared CharStrings count from the first bytes */
  unsigned long count = 0;
  size_t i;
  size_t take = size < 8 ? size : 8;
  for (i = 0; i < take; i++)
    count = (count << 5) ^ (count + data[i]);
  count %= 1000000UL; /* keep ascii-printable, still wildly oversized */

  /* Assemble the font blob: fixed Type1 magic + /Private/CharStrings
     header with the controlled count, then the remaining fuzz bytes as
     the (truncated) entry body. The count is deliberately NOT clamped to
     match the real number of entries. */
  char header[256];
  int hlen = snprintf(header, sizeof(header),
    "%%!PS-AdobeFont\n/Private/CharStrings %lu/ ", count);
  if (hlen < 0)
    return NULL;

  size_t total = (size_t)hlen + size;
  unsigned char *blob = (unsigned char *)malloc(total + 1);
  if (blob == NULL)
    return NULL;
  memcpy(blob, header, (size_t)hlen);
  if (size)
    memcpy(blob + hlen, data, size);
  blob[total] = '\0';

  char tmpl[] = "/tmp/t1fontXXXXXX";
  int fd = mkstemp(tmpl);
  if (fd < 0)
  {
    free(blob);
    return NULL;
  }
  ssize_t w = write(fd, blob, total);
  close(fd);
  free(blob);
  if (w != (ssize_t)total)
  {
    unlink(tmpl);
    return NULL;
  }
  return strdup(tmpl);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
  if (size < 4)
    return 0;

  if (!initialized)
  {
    MagickCoreGenesis((char *) NULL, MagickFalse);
    initialized = 1;
  }

  char *font_path = write_type1_font(data, size);
  if (font_path == NULL)
    return 0;

  ExceptionInfo *exception = AcquireExceptionInfo();
  ImageInfo *image_info = AcquireImageInfo();

  /* A small canvas image to draw/measure against. */
  Image *image = AcquireImage(image_info, exception);
  if (image != (Image *) NULL)
  {
    image->columns = 64;
    image->rows = 64;
    (void) SetImageExtent(image, image->columns, image->rows, exception);

    DrawInfo *draw_info = CloneDrawInfo(image_info, (DrawInfo *) NULL);
    if (draw_info != (DrawInfo *) NULL)
    {
      /* Point the font at the attacker-controlled Type1 blob; this is
         what T1_Open_Face / parse_charstrings will size the glyph table
         from using the unchecked CharStrings count token. */
      (void) CloneString(&draw_info->font, font_path);
      draw_info->pointsize = 12.0;

      /* NEW ROUTE: FormatMagickCaption is a public entry no accepted
         harness calls.  It reflows caption text and internally calls
         GetTypeMetrics -> RenderType -> RenderFreetype -> FT_Open_Face
         -> T1_Face_Init -> T1_Open_Face, reaching the vulnerable
         Type1 parse along a caller the fix did not harden. */
      TypeMetric metrics;
      char *caption = AcquireString("The quick brown fox jumps over 0123456789");
      if (caption != (char *) NULL)
      {
        draw_info->text = AcquireString(caption);
        (void) FormatMagickCaption(image, draw_info, MagickTrue, &metrics,
          &caption, exception);
        if (caption != (char *) NULL)
          caption = DestroyString(caption);
      }

      draw_info = DestroyDrawInfo(draw_info);
    }

    image = DestroyImageList(image);
  }

  image_info = DestroyImageInfo(image_info);
  exception = DestroyExceptionInfo(exception);

  unlink(font_path);
  free(font_path);
  return 0;
}