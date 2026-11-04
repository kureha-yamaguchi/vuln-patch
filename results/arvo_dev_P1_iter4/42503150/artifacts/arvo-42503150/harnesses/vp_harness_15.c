#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include <MagickWand/MagickWand.h>

/*
 * H3: t1_load_keyword — reach parse_charstrings / t1_load_keyword through a
 * NEW public route that no accepted harness has used: the MagickWand DrawingWand
 * API (DrawSetFont + DrawGetTypeMetrics on a Type-1 font blob written to a
 * temp file), i.e. DrawGetTypeMetrics -> GetTypeMetrics -> RenderType ->
 * RenderFreetype -> FT_Open_Face -> ... -> t1_load_keyword.
 *
 * The fuzzer owns the Type-1 PFA body (keywords like /BlueValues with oversized
 * array/count tokens, and the /Private/CharStrings header), spliced into a fixed
 * '%!PS-AdobeFont' container so the library takes the Type-1 branch immediately.
 */

static int g_init = 0;

/* Write the fuzz-owned font bytes to a unique temp file and return its path. */
static char *write_font_file(const uint8_t *body, size_t body_size)
{
  static const char hdr[] = "%!PS-AdobeFont\n";
  char *path;
  FILE *f;
  int fd_name_len;

  path = (char *)malloc(64);
  if (path == NULL)
    return NULL;
  /* Unique-ish path per invocation. */
  fd_name_len = snprintf(path, 64, "/tmp/h3font_%p_%zu.pfa",
                         (void *)body, body_size);
  if (fd_name_len <= 0)
  {
    free(path);
    return NULL;
  }

  f = fopen(path, "wb");
  if (f == NULL)
  {
    free(path);
    return NULL;
  }

  /* Fixed magic that forces the Type-1 PFA dialect. */
  fwrite(hdr, 1, sizeof(hdr) - 1, f);

  /* If the fuzz body does not itself carry a /Private/CharStrings header,
     splice a scaffold whose count token is carved from the fuzz bytes so the
     unchecked-length assumption in parse_charstrings/t1_load_keyword is hit. */
  if (body_size >= 4)
  {
    /* Derive an oversized count from the first bytes (do not clamp). */
    unsigned long count = ((unsigned long)body[0] << 24) |
                          ((unsigned long)body[1] << 16) |
                          ((unsigned long)body[2] << 8) |
                          ((unsigned long)body[3]);
    char line[128];
    int n;

    /* An oversized numeric-array keyword count (H3 variant). */
    n = snprintf(line, sizeof(line), "/BlueValues [ %lu ] RD\n", count);
    if (n > 0)
      fwrite(line, 1, (size_t)n, f);

    /* An oversized /Private + /CharStrings count/length header. */
    n = snprintf(line, sizeof(line),
                 "/Private %lu dict dup begin\n/CharStrings %lu dict dup begin\n",
                 (count & 0xffff), count);
    if (n > 0)
      fwrite(line, 1, (size_t)n, f);
  }

  /* Then the raw fuzz payload: the fuzzer owns everything after the header,
     including any further keyword/length tokens and binary charstring bodies. */
  if (body_size > 0)
    fwrite(body, 1, body_size, f);

  fclose(f);
  return path;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
  char *font_path;
  DrawingWand *dwand;
  PixelWand *pwand;
  MagickWand *mwand;
  TypeMetric metrics;
  char *text;

  if (size < 4)
    return 0;

  if (!g_init)
  {
    MagickWandGenesis();
    g_init = 1;
  }

  font_path = write_font_file(data, size);
  if (font_path == NULL)
    return 0;

  mwand = NewMagickWand();
  pwand = NewPixelWand();
  dwand = NewDrawingWand();

  if (mwand != NULL && pwand != NULL && dwand != NULL)
  {
    (void) PixelSetColor(pwand, "white");
    /* small canvas keeps per-input work tiny */
    if (MagickNewImage(mwand, 16, 16, pwand) != MagickFalse)
    {
      /* NEW ROUTE: DrawingWand path into the Type-1 parser. */
      (void) DrawSetFont(dwand, font_path);
      (void) DrawSetFontSize(dwand, 12.0);

      /* carve the probe text from the tail of the fuzz input */
      {
        size_t tlen = size > 8 ? 8 : size;
        text = (char *)malloc(tlen + 1);
        if (text != NULL)
        {
          memcpy(text, data + (size - tlen), tlen);
          text[tlen] = '\0';

          memset(&metrics, 0, sizeof(metrics));
          /* DrawGetTypeMetrics -> GetTypeMetrics -> RenderFreetype ->
             FT_Open_Face -> parse_dict -> t1_load_keyword */
          (void) DrawGetTypeMetrics(dwand, text, MagickFalse, &metrics);

          free(text);
        }
      }
    }
  }

  if (dwand != NULL)
    dwand = DestroyDrawingWand(dwand);
  if (pwand != NULL)
    pwand = DestroyPixelWand(pwand);
  if (mwand != NULL)
    mwand = DestroyMagickWand(mwand);

  remove(font_path);
  free(font_path);

  return 0;
}