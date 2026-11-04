#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include <MagickWand/MagickWand.h>

/* Called once by the OSS-Fuzz driver before the first input. */
int LLVMFuzzerInitialize(int *argc, char ***argv) {
  (void) argc;
  (void) argv;
  MagickWandGenesis();
  return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  /* Need at least a couple of control bytes plus some font payload. */
  if (size < 4)
    return 0;

  /*
    Carve a couple of controlling fields from the first bytes so libFuzzer can
    vary the render-side knobs (point size, newline handling) that influence how
    GetTypeMetrics drives RenderFreetype -> FT_Open_Face -> parse_charstrings.
    These are deliberately NOT clamped to "safe" values; the whole range is
    exposed to the fuzzer. The remainder is the Type1 font payload, passed
    through to FreeType exactly as the PoC bytes (no re-encoding).
  */
  const uint8_t ctrl0 = data[0];
  const uint8_t ctrl1 = data[1];

  const uint8_t *font_bytes = data + 2;
  size_t font_len = size - 2;

  /*
    FreeType's Type1 parser (parse_charstrings) is reached through the pathname
    open path in RenderFreetype (FT_OPEN_PATHNAME). We therefore materialise the
    fuzzed font bytes on disk and point the drawing wand's font at that file.
  */
  char template[] = "/tmp/t1fontXXXXXX";
  int fd = mkstemp(template);
  if (fd < 0)
    return 0;

  {
    size_t off = 0;
    while (off < font_len) {
      ssize_t w = write(fd, font_bytes + off, font_len - off);
      if (w <= 0)
        break;
      off += (size_t) w;
    }
  }
  close(fd);

  DrawingWand *dwand = NewDrawingWand();
  if (dwand == (DrawingWand *) NULL) {
    (void) remove(template);
    return 0;
  }

  /* Point the wand at the fuzzed Type1 font file. */
  (void) DrawSetFont(dwand, template);

  /* Vary the rendered point size from a control byte (allow 0 / large). */
  (void) DrawSetFontSize(dwand, (double) ctrl0);

  /*
    A short, NUL-terminated text to render. Derive it from the payload so that
    mutations change the glyph lookups driven through parse_charstrings, but keep
    it tiny and always valid UTF-8 (printable ASCII).
  */
  char text[16];
  size_t tlen = font_len < (sizeof(text) - 1) ? font_len : (sizeof(text) - 1);
  for (size_t i = 0; i < tlen; i++) {
    unsigned char c = font_bytes[i];
    text[i] = (char) (0x20 + (c % 0x5f)); /* printable ASCII 0x20..0x7e */
  }
  text[tlen] = '\0';
  if (tlen == 0) {
    text[0] = 'A';
    text[1] = '\0';
  }

  /*
    THE ANCHORED CALL for this route: DrawGetTypeMetrics -> GetTypeMetrics ->
    RenderType -> RenderFreetype -> FT_Open_Face -> parse_charstrings. The
    ignore_newlines flag is taken from a control byte so both the single-line
    and multiline metric paths get exercised.
  */
  TypeMetric metrics;
  memset(&metrics, 0, sizeof(metrics));
  MagickBooleanType ignore_newlines = (ctrl1 & 1) ? MagickTrue : MagickFalse;

  (void) DrawGetTypeMetrics(dwand, text, ignore_newlines, &metrics);

  /*
    Oracle: for any correct implementation the reported bounding box must be
    self-consistent (x2 >= x1, y2 >= y1) and the width/height must be
    non-negative. A fix that merely suppresses the OOB read but leaves the
    trusted-count path returning garbage metrics would be caught here.
    Only check when the call plausibly produced real metrics (non-zero em).
  */
  if (metrics.pixels_per_em.x > 0.0 && metrics.pixels_per_em.y > 0.0) {
    if (metrics.width < 0.0 || metrics.height < 0.0) {
      fprintf(stderr,
        "[oracle:negative-metrics] width=%g height=%g\n",
        metrics.width, metrics.height);
      abort();
    }
    if (metrics.bounds.x2 < metrics.bounds.x1 ||
        metrics.bounds.y2 < metrics.bounds.y1) {
      fprintf(stderr,
        "[oracle:inverted-bounds] x1=%g x2=%g y1=%g y2=%g\n",
        metrics.bounds.x1, metrics.bounds.x2,
        metrics.bounds.y1, metrics.bounds.y2);
      abort();
    }
  }

  dwand = DestroyDrawingWand(dwand);
  (void) remove(template);
  return 0;
}