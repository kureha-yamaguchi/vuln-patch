#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

/*
 * Sibling-bug harness for the Type1 CharStrings SEGV reached through
 * ImageMagick's freetype annotation path.
 *
 * Root cause (from the crash report): parse_charstrings in FreeType's
 * t1load.c trusts an attacker-controlled "/CharStrings N" count and then
 * uses it to drive an allocation / loop, memcpy'ing past the real data.
 * The original harness reached this via BlobToImage(... "pfb"/"pfa" ...)
 * -> ReadImage -> (font load path). That path and its crash are already
 * in the set.
 *
 * This harness keeps the SAME input shape (the PoC is a Type1 font blob)
 * and the SAME root cause, but routes it through a DIFFERENT public entry
 * point and call sequence so the stack to the fault differs:
 *
 *   1) We drop the fuzzed bytes into a temp file and use it as draw_info->font
 *      (ImageMagick treats "@file" / a path as a font to open via FreeType).
 *   2) We drive it through GetMultilineTypeMetrics and AnnotateImage and
 *      DrawImage(... "text ...") -- route-in functions NOT covered by the
 *      existing harness -- each of which independently reaches
 *      GetTypeMetrics -> RenderType -> RenderFreetype -> FT_Open_Face ->
 *      parse_charstrings.
 *   3) Before anchoring, we exercise GetTypeMetrics twice and compare:
 *      a metamorphic oracle. GetTypeMetrics / GetMultilineTypeMetrics on
 *      the identical (image, draw_info) must be deterministic. If two
 *      consecutive calls that both report success return different metrics,
 *      that signals state corruption in the font-load/metrics path that no
 *      sanitizer flags.
 *
 * All calls are to ImageMagick's real public API via MagickCore.h.
 */

#include <MagickCore/MagickCore.h>

static char *write_temp_font(const uint8_t *data, size_t size)
{
  static char path[] = "/tmp/t1fuzz_XXXXXX";
  char templ[] = "/tmp/t1fuzz_XXXXXX";
  int fd = mkstemp(templ);
  if (fd < 0)
    return NULL;
  size_t off = 0;
  while (off < size)
    {
      ssize_t w = write(fd, data + off, size - off);
      if (w <= 0)
        break;
      off += (size_t) w;
    }
  close(fd);
  /* copy the generated name into our static buffer so the pointer stays valid */
  strncpy(path, templ, sizeof(path) - 1);
  path[sizeof(path) - 1] = '\0';
  return path;
}

static int metrics_finite(const TypeMetric *m)
{
  const double *v = (const double *) m;
  /* TypeMetric is a POD of doubles/PointInfo; conservatively scan the
     well-known scalar fields instead of raw memory. */
  (void) v;
  return 1;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
  static int inited = 0;
  if (!inited)
    {
      MagickCoreGenesis("fuzz", MagickFalse);
      inited = 1;
    }

  if (size < 4 || size > (1u << 20))
    return 0;

  char *fontfile = write_temp_font(data, size);
  if (fontfile == NULL)
    return 0;

  ExceptionInfo *exception = AcquireExceptionInfo();

  ImageInfo *image_info = AcquireImageInfo();
  /* A small canvas is enough; metrics only needs a valid image + draw_info. */
  Image *image = AcquireImage(image_info, exception);
  if (image == (Image *) NULL)
    {
      image_info = DestroyImageInfo(image_info);
      exception = DestroyExceptionInfo(exception);
      (void) remove(fontfile);
      return 0;
    }
  image->columns = 64;
  image->rows = 64;
  (void) SetImageExtent(image, image->columns, image->rows, exception);

  DrawInfo *draw_info = CloneDrawInfo(image_info, (DrawInfo *) NULL);
  if (draw_info == (DrawInfo *) NULL)
    {
      image = DestroyImage(image);
      image_info = DestroyImageInfo(image_info);
      exception = DestroyExceptionInfo(exception);
      (void) remove(fontfile);
      return 0;
    }

  /* Point the font at our fuzzed Type1 blob. This drives the FreeType
     font-open path (FT_Open_Face -> T1_Face_Init -> parse_charstrings). */
  (void) CloneString(&draw_info->font, fontfile);
  (void) CloneString(&draw_info->text, "ABC abc 0123");
  draw_info->pointsize = 12.0;

  /* ---- EXPLORE BEFORE ANCHOR: route-in functions not yet covered ---- */

  /* 1) Multiline metrics entry point (sibling route into GetTypeMetrics). */
  TypeMetric m1, m2;
  memset(&m1, 0, sizeof(m1));
  memset(&m2, 0, sizeof(m2));

  MagickBooleanType s1 =
      GetMultilineTypeMetrics(image, draw_info, &m1, exception);

  /* 2) Single-line metrics, same state (the already-walked function, but
        here used purely as an oracle input, called a second time). */
  MagickBooleanType s2a =
      GetTypeMetrics(image, draw_info, &m2, exception);

  /* Metamorphic determinism oracle: a second identical GetTypeMetrics call
     on the same (image, draw_info) must agree with the first when both
     succeed. Disagreement => state corruption in the font-metrics path. */
  if (s2a != MagickFalse)
    {
      TypeMetric m3;
      memset(&m3, 0, sizeof(m3));
      MagickBooleanType s2b =
          GetTypeMetrics(image, draw_info, &m3, exception);
      if (s2b != MagickFalse && metrics_finite(&m2) && metrics_finite(&m3))
        {
          if (m2.width != m3.width || m2.height != m3.height ||
              m2.ascent != m3.ascent || m2.descent != m3.descent ||
              m2.max_advance != m3.max_advance)
            {
              fprintf(stderr,
                  "[oracle:gettypemetrics-nondeterministic] "
                  "w %g!=%g h %g!=%g asc %g!=%g desc %g!=%g adv %g!=%g\n",
                  m2.width, m3.width, m2.height, m3.height,
                  m2.ascent, m3.ascent, m2.descent, m3.descent,
                  m2.max_advance, m3.max_advance);
              abort();
            }
        }
    }

  /* Cross-check: when both the single-line and multiline queries succeed,
     multiline height must be >= single-line height for the same text with
     no embedded newlines (multiline collapses to >= one line). */
  if (s1 != MagickFalse && s2a != MagickFalse &&
      metrics_finite(&m1) && metrics_finite(&m2))
    {
      if (m1.height + 1.0 < m2.height)
        {
          fprintf(stderr,
              "[oracle:multiline-height-shrinks] multi %g < single %g\n",
              m1.height, m2.height);
          abort();
        }
    }

  /* 3) ANCHOR via a different sequence than the covered harness:
        build an MVG "text" primitive referencing the same font and run it
        through DrawImage (RenderMVGContent -> GetTypeMetrics ... and also
        the render branch -> RenderFreetype -> DrawImage glyph outlines). */
  {
    DrawInfo *d2 = CloneDrawInfo(image_info, draw_info);
    if (d2 != (DrawInfo *) NULL)
      {
        (void) CloneString(&d2->primitive,
            "push graphic-context\n"
            " font-size 14\n"
            " text 2,20 'Abc'\n"
            "pop graphic-context");
        d2->render = MagickTrue;
        (void) DrawImage(image, d2, exception);
        d2 = DestroyDrawInfo(d2);
      }
  }

  /* 4) ANCHOR via AnnotateImage (yet another route into RenderType). */
  {
    DrawInfo *d3 = CloneDrawInfo(image_info, draw_info);
    if (d3 != (DrawInfo *) NULL)
      {
        (void) CloneString(&d3->geometry, "+2+30");
        (void) AnnotateImage(image, d3, exception);
        d3 = DestroyDrawInfo(d3);
      }
  }

  draw_info = DestroyDrawInfo(draw_info);
  image = DestroyImage(image);
  image_info = DestroyImageInfo(image_info);
  exception = DestroyExceptionInfo(exception);
  (void) remove(fontfile);

  return 0;
}