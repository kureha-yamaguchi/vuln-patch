#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

/*
 * Sibling-bug harness for the Type1 parse_charstrings SEGV
 * (FreeType t1load.c, reached through ImageMagick font rendering).
 *
 * ROOT CAUSE (from the crash report): parse_charstrings in t1load.c trusts a
 * count value taken from the "/CharStrings N" (and "/Subrs N") directive in a
 * Type1 font program. When that count disagrees with the actual number of
 * entries that follow (or is absurdly large / zero / negative), the parser
 * sizes a table from the declared count and then memcpy's / indexes based on
 * the real token stream, walking off the allocation -> SEGV in __asan_memcpy.
 *
 * The already-found path drives the PoC font bytes straight into the TTF/Type1
 * reader via BlobToImage(...,"PFB/PFA auto-detect"...). To add NEW evidence we
 * reach the SAME parse_charstrings region through a DIFFERENT public entry
 * point and a DIFFERENT call ORDER:
 *
 *   1) Build a DrawInfo whose font is an on-disk "@file" pointing at the
 *      fuzzed Type1 program, and drive it through GetMultilineTypeMetrics()
 *      and GetTypeMetrics() directly (metrics-only, render==MagickFalse path)
 *      -> RenderType -> RenderFreetype -> FT_Open_Face -> parse_charstrings.
 *      That is the GetTypeMetrics route-in, NOT the ReadImage/DrawImage route
 *      the original crash took, so the stack to the fault differs.
 *
 *   2) ORACLE: GetTypeMetrics and GetMultilineTypeMetrics must agree for a
 *      single-line input. A single physical line of text has exactly one
 *      "multiline" row, so the two metrics calls must yield identical bounding
 *      geometry. If the declared-count confusion in the Type1 parser produces
 *      a face that yields inconsistent metrics between the two entry points
 *      (without crashing), that is a latent sibling defect no sanitizer flags.
 *
 * We feed (data,size) as the raw font program, same bytes-to-API mapping as the
 * reference: no length prefix, no re-encoding.
 */

#include <MagickCore/MagickCore.h>

static volatile int g_init = 0;

static void ensure_init(void)
{
  if (!g_init) {
    MagickCoreGenesis("fuzz", MagickFalse);
    g_init = 1;
  }
}

static int write_font_file(char *path, size_t pathlen,
                           const uint8_t *data, size_t size)
{
  /* Create a unique temp file and write the fuzzed font program verbatim. */
  snprintf(path, pathlen, "/tmp/fuzzfont_%d_%zu.pfa", (int) getpid_fallback(), size);
  FILE *f = fopen(path, "wb");
  if (f == NULL)
    return 0;
  if (size != 0)
    (void) fwrite(data, 1, size, f);
  fclose(f);
  return 1;
}

/* Avoid pulling in unistd.h assumptions across builds. */
#include <unistd.h>
static int getpid_fallback(void) { return (int) getpid(); }

static int metrics_finite_and_sane(const TypeMetric *m)
{
  /* Reject NaN/Inf; those would come from garbage advances. */
  const double vals[] = {
    m->width, m->height, m->ascent, m->descent, m->max_advance,
    m->bounds.x1, m->bounds.y1, m->bounds.x2, m->bounds.y2
  };
  size_t i;
  for (i = 0; i < sizeof(vals)/sizeof(vals[0]); i++) {
    double v = vals[i];
    if (v != v)            /* NaN */
      return 0;
    if (v > 1e300 || v < -1e300)
      return 0;
  }
  return 1;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
  if (size < 16 || size > (1u << 20))
    return 0;

  /* Cheap pre-filter: the Type1/parse_dict path is only reached for programs
   * that look like PostScript font programs. The recorded PoC starts with
   * "%!PS-AdobeFont". Keep that gate loose so mutations still get through. */
  /* (No hard requirement; Freetype's own detection decides.) */

  ensure_init();

  char fontpath[256];
  if (!write_font_file(fontpath, sizeof(fontpath), data, size))
    return 0;

  ExceptionInfo *exception = AcquireExceptionInfo();
  ImageInfo *image_info = AcquireImageInfo();

  /* A tiny canvas to render metrics against. */
  Image *image = AcquireImage(image_info, exception);
  if (image == (Image *) NULL) {
    (void) remove(fontpath);
    image_info = DestroyImageInfo(image_info);
    exception = DestroyExceptionInfo(exception);
    return 0;
  }
  image->columns = 64;
  image->rows = 64;
  (void) SetImageExtent(image, image->columns, image->rows, exception);

  DrawInfo *draw_info = CloneDrawInfo(image_info, (DrawInfo *) NULL);
  if (draw_info == (DrawInfo *) NULL) {
    image = DestroyImage(image);
    (void) remove(fontpath);
    image_info = DestroyImageInfo(image_info);
    exception = DestroyExceptionInfo(exception);
    return 0;
  }

  /* Point the font at our on-disk Type1 program via the "@path" convention
   * RenderFreetype honours (args.pathname = font+1 when it starts with '@').
   * This forces FT_Open_Face on our fuzzed bytes -> T1_Face_Init ->
   * T1_Open_Face -> parse_dict -> t1_load_keyword -> parse_charstrings. */
  {
    char fontref[300];
    snprintf(fontref, sizeof(fontref), "@%s", fontpath);
    (void) CloneString(&draw_info->font, fontref);
  }

  /* Single physical line of text: the two metrics entry points must agree. */
  (void) CloneString(&draw_info->text, "Agd1");
  draw_info->render = MagickFalse;

  TypeMetric m_single, m_multi;
  memset(&m_single, 0, sizeof(m_single));
  memset(&m_multi, 0, sizeof(m_multi));

  /* Route A: single-line metrics (GetTypeMetrics -> RenderType -> RenderType). */
  MagickBooleanType ok_single =
      GetTypeMetrics(image, draw_info, &m_single, exception);

  /* Route B: multiline metrics (GetMultilineTypeMetrics), a DIFFERENT route-in
   * into the same RenderType/RenderFreetype/parse_charstrings region. */
  MagickBooleanType ok_multi =
      GetMultilineTypeMetrics(image, draw_info, &m_multi, exception);

  /* ---- Metamorphic oracle ---------------------------------------------- */
  /* For text with exactly one line and no embedded newline, the multiline
   * metrics are the single-line metrics. A correctly parsed face must return
   * the same width/height from both APIs. A face mangled by the declared-count
   * confusion can yield inconsistent geometry without tripping a sanitizer. */
  if (ok_single != MagickFalse && ok_multi != MagickFalse) {
    if (!metrics_finite_and_sane(&m_single) ||
        !metrics_finite_and_sane(&m_multi)) {
      fprintf(stderr,
              "[oracle:t1metrics-nonfinite] Type1 face produced non-finite "
              "metrics (single w=%g h=%g, multi w=%g h=%g)\n",
              m_single.width, m_single.height, m_multi.width, m_multi.height);
      abort();
    }

    /* Single-line text: heights must match (same one row). Allow a small
     * tolerance for internal rounding/scaling but catch gross disagreement. */
    double dh = m_single.height - m_multi.height;
    if (dh < 0) dh = -dh;
    double dw = m_single.width - m_multi.width;
    if (dw < 0) dw = -dw;

    double hmax = (m_single.height > m_multi.height ? m_single.height
                                                    : m_multi.height);
    double wmax = (m_single.width > m_multi.width ? m_single.width
                                                  : m_multi.width);
    if (hmax < 1.0) hmax = 1.0;
    if (wmax < 1.0) wmax = 1.0;

    /* GetMultilineTypeMetrics returns the max line width and total height;
     * for a single line these should equal the single-line values. Use a
     * relative tolerance to avoid false positives from legitimate layout. */
    if (dh > 0.5 * hmax) {
      fprintf(stderr,
              "[oracle:t1metrics-height] single vs multiline height disagree "
              "for single-line text: single=%g multi=%g\n",
              m_single.height, m_multi.height);
      abort();
    }
    if (dw > 0.5 * wmax) {
      fprintf(stderr,
              "[oracle:t1metrics-width] single vs multiline width disagree "
              "for single-line text: single=%g multi=%g\n",
              m_single.width, m_multi.width);
      abort();
    }
  }

  /* Cleanup. */
  draw_info = DestroyDrawInfo(draw_info);
  image = DestroyImage(image);
  (void) remove(fontpath);
  image_info = DestroyImageInfo(image_info);
  exception = DestroyExceptionInfo(exception);

  return 0;
}