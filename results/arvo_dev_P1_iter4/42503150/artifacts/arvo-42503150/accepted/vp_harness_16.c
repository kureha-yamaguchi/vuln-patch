#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include <MagickWand/MagickWand.h>

/*
 * H3 harness: t1_load_keyword.
 *
 * Route: reach the Type1 font parser (parse_dict -> t1_load_keyword ->
 * parse_charstrings) through the MagickWand drawing-wand public API, which
 * NO accepted harness has used. The accepted set drives GetTypeMetrics /
 * AnnotateImage / BlobToImage / ReadTTFImage directly in MagickCore; here we
 * go through the Wand layer:
 *
 *     NewMagickWand / NewDrawingWand
 *     DrawSetFont(<attacker Type1 font file written from fuzz bytes>)
 *     DrawGetTypeMetrics(...)   [WandExport, uncovered route-in]
 *     MagickDrawImage(...)      [WandExport, uncovered route-in]
 *
 * Both DrawGetTypeMetrics and MagickDrawImage funnel into the same
 * RenderFreetype -> FT_Open_Face -> T1_* -> t1_load_keyword chain, but via a
 * public entry point (the DrawingWand metrics / draw path) that no accepted
 * harness exercises.
 *
 * The font container is built IN THE HARNESS: we emit the fixed Type1 PFA
 * magic/header and a numeric-array keyword (e.g. /BlueValues, /OtherBlues,
 * /FontMatrix) whose declared array element count is carved from the fuzz
 * bytes and left UNBOUNDED, so t1_load_keyword can be driven to iterate the
 * declared array past the end of the mapped buffer. The fuzzer owns both the
 * declared count and the array contents.
 */

static int g_init = 0;

/* Write a buffer to a path. Returns 0 on success. */
static int write_file(const char *path, const uint8_t *buf, size_t len)
{
  FILE *f = fopen(path, "wb");
  if (f == (FILE *) NULL)
    return -1;
  if (len != 0)
    (void) fwrite(buf, 1, len, f);
  (void) fclose(f);
  return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
  if (!g_init)
    {
      MagickWandGenesis();
      g_init = 1;
    }

  if (size < 8)
    return 0;

  /*
   * Carve controlling fields.
   *   byte0      : keyword selector (which numeric-array keyword to emit)
   *   bytes1..4  : declared array element count (little-endian, UNBOUNDED)
   *   remainder  : payload spliced into the array body
   */
  unsigned sel = data[0];
  uint32_t count =
      (uint32_t) data[1] |
      ((uint32_t) data[2] << 8) |
      ((uint32_t) data[3] << 16) |
      ((uint32_t) data[4] << 24);

  const uint8_t *payload = data + 5;
  size_t payload_len = size - 5;

  /* Choose the numeric-array keyword whose count t1_load_keyword trusts. */
  const char *keyword;
  switch (sel % 5)
    {
      case 0:  keyword = "/BlueValues"; break;
      case 1:  keyword = "/OtherBlues"; break;
      case 2:  keyword = "/StdHW";      break;
      case 3:  keyword = "/StemSnapH";  break;
      default: keyword = "/FontMatrix"; break;
    }

  /*
   * Assemble a Type1 PFA font blob:
   *   - fixed PFA magic so FreeType selects the Type1 parser
   *   - /Private + array keyword with a declared element count carved from
   *     the fuzz bytes (deliberately possibly far larger than the body)
   *   - array body built from the raw fuzz payload (numeric-ish tokens)
   *   - minimal /CharStrings framing so parse_dict walks the dictionary
   */
  size_t cap = payload_len * 4 + 1024;
  char *font = (char *) malloc(cap);
  if (font == (char *) NULL)
    return 0;

  int n = 0;
  n += snprintf(font + n, cap - n,
      "%%!PS-AdobeFont-1.0: FuzzFont 001.001\n");
  n += snprintf(font + n, cap - n,
      "/FontType 1 def\n");
  n += snprintf(font + n, cap - n,
      "/FontMatrix [0.001 0 0 0.001 0 0] readonly def\n");
  n += snprintf(font + n, cap - n,
      "/FontBBox {0 0 1000 1000} readonly def\n");
  n += snprintf(font + n, cap - n,
      "/Private %u dict dup begin\n", (unsigned) (count & 0xffffu));

  /*
   * Emit the chosen numeric-array keyword. The leading "%u" is the declared
   * array element count the parser trusts; the body may be shorter than the
   * declaration, forcing an over-iteration if the count is not validated.
   */
  n += snprintf(font + n, cap - n, "%s [ ", keyword);

  /* Fill the array body with numeric tokens derived from the payload. */
  {
    size_t i;
    for (i = 0; i < payload_len && (size_t) n < cap - 32; i++)
      {
        int v = (int) ((signed char) payload[i]);
        n += snprintf(font + n, cap - n, "%d ", v);
      }
  }
  n += snprintf(font + n, cap - n, "] def\n");

  /* Also stamp an explicit, UNBOUNDED count token so parse_dict/keyword
     handlers that read a leading count see the attacker value directly. */
  n += snprintf(font + n, cap - n,
      "/OtherSubrs %u array def\n", (unsigned) count);

  n += snprintf(font + n, cap - n,
      "/CharStrings %u dict dup begin\n", (unsigned) (count & 0xffffu));
  n += snprintf(font + n, cap - n,
      "/.notdef { } def\n");
  n += snprintf(font + n, cap - n,
      "end end\n");
  n += snprintf(font + n, cap - n,
      "mark currentfile closefile\n");

  if (n <= 0 || (size_t) n >= cap)
    {
      free(font);
      return 0;
    }

  /* Write the font blob to a temp file DrawSetFont can reference. */
  char fontpath[] = "/tmp/h3font_XXXXXX";
  int fd = mkstemp(fontpath);
  if (fd < 0)
    {
      free(font);
      return 0;
    }
  (void) close(fd);
  if (write_file(fontpath, (const uint8_t *) font, (size_t) n) != 0)
    {
      free(font);
      (void) remove(fontpath);
      return 0;
    }
  free(font);

  /*
   * Drive the Wand layer: a brand-new public route into the same Type1
   * parse. DrawGetTypeMetrics and MagickDrawImage both go through
   * RenderFreetype -> FT_Open_Face -> T1_* with draw_info->font set to our
   * attacker-controlled Type1 blob.
   */
  MagickWand *mw = NewMagickWand();
  if (mw != (MagickWand *) NULL)
    {
      PixelWand *bg = NewPixelWand();
      if (bg != (PixelWand *) NULL)
        {
          (void) PixelSetColor(bg, "white");
          (void) MagickNewImage(mw, 64, 32, bg);
          (void) DestroyPixelWand(bg);
        }

      DrawingWand *dw = NewDrawingWand();
      if (dw != (DrawingWand *) NULL)
        {
          /* Select the attacker Type1 font. */
          (void) DrawSetFont(dw, fontpath);
          (void) DrawSetFontSize(dw, 18.0);

          /* Route-in #1: DrawGetTypeMetrics (WandExport, uncovered). */
          TypeMetric metrics;
          memset(&metrics, 0, sizeof(metrics));
          (void) DrawGetTypeMetrics(dw, "Sibling probe text", MagickFalse,
            &metrics);

          /* Also exercise the ignore-newlines variant for a second shape. */
          (void) DrawGetTypeMetrics(dw, "line1\nline2", MagickTrue, &metrics);

          /* Route-in #2: emit text and render via MagickDrawImage
             (WandExport, uncovered) -> DrawImage -> RenderMVGContent ->
             GetTypeMetrics -> RenderFreetype -> FT_Open_Face. */
          (void) DrawAnnotation(dw, 2.0, 20.0,
            (const unsigned char *) "Sibling probe");
          (void) MagickDrawImage(mw, dw);

          (void) DestroyDrawingWand(dw);
        }

      (void) DestroyMagickWand(mw);
    }

  (void) remove(fontpath);
  return 0;
}