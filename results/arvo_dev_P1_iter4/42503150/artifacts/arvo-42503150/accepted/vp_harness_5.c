#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include <MagickCore/MagickCore.h>

static int initialized = 0;

/*
 * H6: route in through the TTF coder.
 *
 * ReadTTFImage(coders/ttf.c) treats image_info->filename as a *type name*,
 * but when fed a raw font blob it copies the blob to disk, then renders a
 * fixed sample-text MVG script. That drives:
 *   DrawImage -> RenderMVGContent -> GetTypeMetrics -> RenderType ->
 *   RenderFreetype -> FT_Open_Face -> T1_Face_Init -> T1_Open_Face ->
 *   parse_dict -> t1_load_keyword -> parse_charstrings
 * which is the crashing Type1 parser. This is a distinct public coder entry
 * (BlobToImage with magick="TTF") versus the accepted harnesses that call
 * the annotate / MVG / GetTypeMetrics APIs directly.
 *
 * The root cause: parse_charstrings trusts the numeric token after
 * '/CharStrings' without bounding it to the stream. We carve that count
 * explicitly from the fuzz bytes and give it the whole range, then splice
 * the remaining fuzz bytes into the font body so mutation can vary the
 * entry lengths too.
 */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
  if (!initialized)
    {
      MagickCoreGenesis((char *) NULL, MagickFalse);
      initialized = 1;
    }

  if (size < 6)
    return 0;

  /*
    Carve the controlling CharStrings count token from the first 4 bytes.
    Give it the full 32-bit range (no clamp) so the fuzzer can drive the
    unchecked length past the actual stream size.
  */
  uint32_t charstrings_count =
      ((uint32_t) data[0]) |
      ((uint32_t) data[1] << 8) |
      ((uint32_t) data[2] << 16) |
      ((uint32_t) data[3] << 24);

  /* A second carved token controls an individual RD/-| binary length. */
  uint32_t rd_len =
      ((uint32_t) data[4]) |
      ((uint32_t) data[5] << 8);

  const uint8_t *body = data + 6;
  size_t body_size = size - 6;

  /*
    Build a Type1 PFA container in-harness: fixed magic that makes FreeType
    take the Type1 branch, a /Private dict announcing /CharStrings with the
    attacker-controlled (possibly huge) count, then an entry whose declared
    RD length is likewise attacker-controlled, followed by the raw fuzz body.
    The fuzzer "starts inside the right dialect" and only has to vary the
    carved numeric fields and the trailing bytes.
  */
  char header[512];
  int hn = snprintf(header, sizeof(header),
      "%%!PS-AdobeFont-1.0: FuzzFont 001.001\n"
      "/FontType 1 def\n"
      "/FontMatrix [0.001 0 0 0.001 0 0] readonly def\n"
      "dup /Private 1 dict dup begin\n"
      "/CharStrings %u dict dup begin\n"
      "/.notdef %u RD ",
      (unsigned) charstrings_count,
      (unsigned) rd_len);

  if (hn <= 0)
    return 0;
  if ((size_t) hn >= sizeof(header))
    hn = (int) sizeof(header) - 1;

  size_t total = (size_t) hn + body_size;
  unsigned char *font = (unsigned char *) malloc(total ? total : 1);
  if (font == (unsigned char *) NULL)
    return 0;

  memcpy(font, header, (size_t) hn);
  if (body_size)
    memcpy(font + hn, body, body_size);

  /*
    Acquire an ImageInfo, force the TTF coder so ReadTTFImage runs, and
    hand the font blob to BlobToImage. ReadTTFImage will persist the blob
    to a temp file and render sample text against it through the Type1
    parser named in the crash stack.
  */
  ImageInfo *image_info = AcquireImageInfo();
  if (image_info == (ImageInfo *) NULL)
    {
      free(font);
      return 0;
    }

  (void) CopyMagickString(image_info->magick, "TTF", MagickPathExtent);
  (void) CopyMagickString(image_info->filename, "ttf:", MagickPathExtent);

  ExceptionInfo *exception = AcquireExceptionInfo();
  if (exception == (ExceptionInfo *) NULL)
    {
      image_info = DestroyImageInfo(image_info);
      free(font);
      return 0;
    }

  Image *image = BlobToImage(image_info, font, total, exception);
  if (image != (Image *) NULL)
    image = DestroyImageList(image);

  exception = DestroyExceptionInfo(exception);
  image_info = DestroyImageInfo(image_info);
  free(font);
  return 0;
}