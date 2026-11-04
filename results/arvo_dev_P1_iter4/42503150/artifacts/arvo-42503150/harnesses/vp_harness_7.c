#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include "MagickCore/MagickCore.h"

static int initialized = 0;

/*
 * H7: RenderMVGContent route.
 *
 * We build an MVG script in the harness that selects an attacker-controlled
 * Type 1 font via 'font @<path>' and emits a 'text' primitive, then drive it
 * through DrawImage().  DrawImage -> RenderMVGContent -> GetTypeMetrics ->
 * RenderType -> RenderFreetype -> FT_Open_Face -> ... -> parse_charstrings.
 *
 * The fuzzer owns the font bytes (and thus the unchecked /CharStrings count
 * token), spliced into a Type1 PFA container.  We only emit the fixed magic
 * header that makes FreeType take the Type1 branch; the count/length fields
 * come straight from the fuzz input so libFuzzer can drive the stated
 * assumption violation.
 *
 * This is a distinct public entry point (DrawImage on an MVG DrawInfo) from
 * the BlobToImage / ReadTTFImage / GetTypeMetrics routes already walked.
 */
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
  static char font_path[] = "/tmp/h7_t1_fontXXXXXX";
  static int have_path = 0;

  ExceptionInfo
    *exception;

  Image
    *image;

  ImageInfo
    *image_info;

  DrawInfo
    *draw_info;

  FILE
    *fp;

  int
    fd;

  if (initialized == 0)
    {
      MagickCoreGenesis((char *) NULL, MagickFalse);
      initialized = 1;
    }

  if (size < 1)
    return 0;

  /*
    Build a Type1 PFA font container from the fuzz bytes.  The first bytes of
    the recorded PoC are the magic '%!PS-AdobeFont' followed by the
    /Private/CharStrings header with the oversized count token.  We emit the
    magic prefix unconditionally so the parser commits to the Type1 dialect,
    then splice the fuzz input (which the fuzzer mutates freely, including the
    count/length tokens) as the dictionary body.

    If the fuzz input already begins with '%!' we trust it wholesale so the
    recorded PoC passes through unchanged; otherwise we prepend the magic.
  */
  if (have_path == 0)
    {
      fd = mkstemp(font_path);
      if (fd < 0)
        return 0;
      close(fd);
      have_path = 1;
    }

  fp = fopen(font_path, "wb");
  if (fp == (FILE *) NULL)
    return 0;

  if (size >= 2 && data[0] == '%' && data[1] == '!')
    {
      /* PoC shape: write the fuzz bytes verbatim. */
      fwrite(data, 1, size, fp);
    }
  else
    {
      static const char magic[] = "%!PS-AdobeFont\n";
      fwrite(magic, 1, sizeof(magic) - 1, fp);
      fwrite(data, 1, size, fp);
    }
  fclose(fp);

  exception = AcquireExceptionInfo();

  /*
    A tiny 1x1 canvas; MVG rendering needs a real image to draw onto, but the
    crash is reached during text-metrics parsing of the font, before pixels
    matter.
  */
  image_info = AcquireImageInfo();
  (void) CopyMagickString(image_info->magick, "MVG", MagickPathExtent);
  image = AcquireImage(image_info, exception);
  if (image == (Image *) NULL)
    {
      image_info = DestroyImageInfo(image_info);
      exception = DestroyExceptionInfo(exception);
      return 0;
    }
  image->columns = 16;
  image->rows = 16;
  if (SetImageExtent(image, image->columns, image->rows, exception) ==
      MagickFalse)
    {
      image = DestroyImageList(image);
      image_info = DestroyImageInfo(image_info);
      exception = DestroyExceptionInfo(exception);
      return 0;
    }

  /*
    Construct the MVG primitive that references the attacker font and asks for
    text to be laid out, which forces GetTypeMetrics -> RenderFreetype.
  */
  draw_info = CloneDrawInfo(image_info, (DrawInfo *) NULL);
  if (draw_info != (DrawInfo *) NULL)
    {
      char
        mvg[MagickPathExtent];

      (void) FormatLocaleString(mvg, MagickPathExtent,
        "push graphic-context\n"
        "font '@%s'\n"
        "font-size 18\n"
        "text 0,10 'Ag'\n"
        "pop graphic-context",
        font_path);

      (void) CloneString(&draw_info->primitive, mvg);

      /* Drive the new route: DrawImage -> RenderMVGContent. */
      (void) DrawImage(image, draw_info, exception);

      draw_info = DestroyDrawInfo(draw_info);
    }

  image = DestroyImageList(image);
  image_info = DestroyImageInfo(image_info);
  exception = DestroyExceptionInfo(exception);

  return 0;
}