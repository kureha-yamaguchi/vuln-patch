#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

/* ImageMagick public API */
#include <MagickWand/MagickWand.h>
#include <MagickCore/MagickCore.h>

/*
 * Sibling-bug harness for the Type1 parse_charstrings SEGV reached through
 * ImageMagick's FreeType rendering path.
 *
 * Root cause: parse_charstrings in FreeType's t1load.c trusts an attacker
 * controlled count ("/CharStrings 2" in the PoC) and then performs a memcpy
 * whose size/pointer are derived from the parsed-but-unvalidated font body.
 * The crash is reached via GetTypeMetrics -> RenderType -> RenderFreetype
 * -> FT_Open_Face -> ... -> parse_charstrings.
 *
 * The already-found path drives the font blob as an *image* (BlobToImage ->
 * ReadTTFImage -> DrawImage -> RenderMVGContent -> GetTypeMetrics).
 *
 * This harness deliberately diverges: it treats the fuzzed bytes as a *font
 * file* that it hands directly to the annotation / type-metrics entry points
 * of the DrawingWand + MagickWand family, so the innermost fault (parse_charstrings)
 * is reached along a different stack:
 *
 *     MagickDrawImage / DrawGetTypeMetrics (WandExport)
 *         -> ... -> GetMultilineTypeMetrics -> RenderType -> RenderFreetype
 *
 * It also adds a metamorphic oracle around GetTypeMetrics vs
 * GetMultilineTypeMetrics: for single-line text these must agree on the
 * basic advance width within a tolerance; a disagreement that is not a
 * library-reported failure indicates a correctness bug no sanitizer flags.
 */

static int g_init = 0;

static char *write_font_tempfile(const uint8_t *data, size_t size)
{
  /* Write the raw fuzzed bytes to a temp file so FreeType opens them as a
     font pathname (RenderFreetype uses FT_OPEN_PATHNAME on draw_info->font). */
  char *path = (char *)malloc(64);
  if (path == NULL)
    return NULL;
  snprintf(path, 64, "/tmp/fuzzfont-%d.pfa", (int)(size & 0x7fffffff));
  FILE *f = fopen(path, "wb");
  if (f == NULL) {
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
  if (size < 4 || size > (1u << 20))
    return 0;

  if (!g_init) {
    MagickWandGenesis();
    g_init = 1;
  }

  /* The PoC is a Type1 font body ("%!PS-AdobeFont ... /CharStrings 2 ...").
     Persist it so ImageMagick's font machinery loads it via FT_Open_Face. */
  char *font_path = write_font_tempfile(data, size);
  if (font_path == NULL)
    return 0;

  MagickWand *mw = NewMagickWand();
  if (mw == NULL) {
    remove(font_path);
    free(font_path);
    return 0;
  }

  /* Small canvas so the metrics/annotate path actually renders. */
  PixelWand *bg = NewPixelWand();
  if (bg != NULL)
    PixelSetColor(bg, "white");
  if (MagickNewImage(mw, 64, 32, bg) == MagickFalse) {
    if (bg) DestroyPixelWand(bg);
    DestroyMagickWand(mw);
    remove(font_path);
    free(font_path);
    return 0;
  }

  DrawingWand *dw = NewDrawingWand();
  if (dw == NULL) {
    if (bg) DestroyPixelWand(bg);
    DestroyMagickWand(mw);
    remove(font_path);
    free(font_path);
    return 0;
  }

  /* Point the drawing wand at the fuzzed font. This causes RenderFreetype to
     FT_Open_Face() our file, driving the Type1 parser (parse_charstrings). */
  (void) DrawSetFont(dw, font_path);
  DrawSetFontSize(dw, 18.0);

  /* ---- Entry point #1: DrawGetTypeMetrics (WandExport, route-in),
     a path NOT taken by the already-covered BlobToImage/ReadTTFImage set. ---- */
  const char *sample = "AbcXyz";

  TypeMetric single_metrics;
  TypeMetric multi_metrics;
  memset(&single_metrics, 0, sizeof(single_metrics));
  memset(&multi_metrics, 0, sizeof(multi_metrics));

  MagickBooleanType ok_single =
      DrawGetTypeMetrics(dw, sample, MagickTrue, &single_metrics);

  /* ---- Entry point #2: multiline type metrics (ignore_newlines = MagickFalse),
     which routes through GetMultilineTypeMetrics -> RenderType, a different
     caller of the touched region than GetTypeMetrics alone. ---- */
  MagickBooleanType ok_multi =
      DrawGetTypeMetrics(dw, sample, MagickFalse, &multi_metrics);

  /* ---- Metamorphic oracle ----------------------------------------------
     For a single-line string with no embedded newlines, the multiline
     metrics computation must reduce to the single-line case: the reported
     text width must match. Any correct implementation satisfies this.
     Only check when BOTH calls succeeded (library accepted the font), so we
     never report a false positive on a rejected font. */
  if (ok_single != MagickFalse && ok_multi != MagickFalse) {
    double ws = single_metrics.width;
    double wm = multi_metrics.width;
    double diff = ws - wm;
    if (diff < 0) diff = -diff;
    double scale = (ws > wm ? ws : wm);
    if (scale < 1.0) scale = 1.0;
    /* Generous tolerance: 5% + 1px. A genuine divergence means the two
       metrics code paths disagree on the same single-line input. */
    if (diff > (scale * 0.05 + 1.0)) {
      fprintf(stderr,
              "[oracle:metrics-consistency] single-line width=%g differs from "
              "multiline width=%g (diff=%g) for identical single-line text\n",
              ws, wm, diff);
      abort();
    }
    /* Ascent/descent should be identical for the same font/size on the same
       single line regardless of the multiline flag. */
    double as = single_metrics.ascent;
    double am = multi_metrics.ascent;
    double ad = as - am;
    if (ad < 0) ad = -ad;
    if (ad > 1.0) {
      fprintf(stderr,
              "[oracle:metrics-ascent] single-line ascent=%g differs from "
              "multiline ascent=%g for identical single-line text\n",
              as, am);
      abort();
    }
  }

  /* ---- Entry point #3: actually render annotated text through MagickDrawImage,
     exercising DrawImage -> RenderMVGContent with the same fuzzed font loaded.
     This reaches the region via a DrawingWand-built primitive list rather than
     the TTF coder's synthetic MVG. ---- */
  PixelWand *fg = NewPixelWand();
  if (fg != NULL)
    PixelSetColor(fg, "black");
  if (fg != NULL)
    DrawSetFillColor(dw, fg);
  DrawAnnotation(dw, 2.0, 20.0, (const unsigned char *)sample);
  (void) MagickDrawImage(mw, dw);

  if (fg) DestroyPixelWand(fg);
  if (bg) DestroyPixelWand(bg);
  DestroyDrawingWand(dw);
  DestroyMagickWand(mw);

  remove(font_path);
  free(font_path);
  return 0;
}