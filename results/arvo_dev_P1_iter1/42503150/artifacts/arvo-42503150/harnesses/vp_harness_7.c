#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include <MagickCore/MagickCore.h>
#include <MagickWand/MagickWand.h>

/*
 * Sibling-bug harness for the Type1 CharStrings parse_charstrings SEGV.
 *
 * Root cause: when a Type1 font font-program declares a /CharStrings count
 * (e.g. "/CharStrings 2" in the PoC) parse_charstrings in FreeType trusts
 * that count / the following token stream and ends up with an out-of-bounds
 * memcpy while the ImageMagick text-render path (RenderFreetype ->
 * FT_Open_Face) is building glyph metrics.
 *
 * The already-found crash walks:  BlobToImage -> ReadTTFImage -> DrawImage
 *   -> RenderMVGContent -> GetTypeMetrics -> RenderType -> RenderFreetype
 *   -> FT_Open_Face -> ... -> parse_charstrings.
 *
 * This harness keeps the SAME input shape (the raw Type1 font-program bytes)
 * but routes it in through a DIFFERENT public entry point so the stack to the
 * fault differs:
 *
 *   1) The fuzzed bytes are written to a real temp file, and that file is
 *      installed as the DrawInfo->font (direct font path) rather than being
 *      decoded as a TTF image.  We then call GetMultilineTypeMetrics and
 *      AnnotateImage directly -- neither is on the already-walked path and
 *      both re-enter RenderFreetype / FT_Open_Face from a new caller chain.
 *
 *   2) We also drive GetTypeMetrics twice (idempotence oracle): computing
 *      metrics for the same text with the same font must produce the same
 *      width/height.  A mismatch that is not a crash is a wrong-output bug
 *      no sanitizer would catch.
 *
 * All calls are the project's real public API.
 */

static char *write_temp_font(const uint8_t *data, size_t size)
{
  char *path = (char *) malloc(64);
  if (path == (char *) NULL)
    return (char *) NULL;
  strcpy(path, "/tmp/t1fuzz_XXXXXX");
  int fd = mkstemp(path);
  if (fd < 0)
    {
      free(path);
      return (char *) NULL;
    }
  size_t off = 0;
  while (off < size)
    {
      ssize_t w = write(fd, data + off, size - off);
      if (w <= 0)
        break;
      off += (size_t) w;
    }
  close(fd);
  return path;
}

static int g_init = 0;

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
  if (size < 4 || size > (1 << 20))
    return 0;

  if (g_init == 0)
    {
      MagickCoreGenesis("fuzz", MagickFalse);
      g_init = 1;
    }

  /* Persist the fuzzed Type1 font-program bytes verbatim to a file so the
     renderer's FT_Open_Face loads them through the direct font-path route. */
  char *font_path = write_temp_font(data, size);
  if (font_path == (char *) NULL)
    return 0;

  ExceptionInfo *exception = AcquireExceptionInfo();

  /* A small canvas image to render onto / measure against. */
  ImageInfo *image_info = AcquireImageInfo();
  Image *image = AcquireImage(image_info, exception);
  if (image == (Image *) NULL)
    {
      image_info = DestroyImageInfo(image_info);
      exception = DestroyExceptionInfo(exception);
      (void) remove(font_path);
      free(font_path);
      return 0;
    }
  (void) SetImageExtent(image, 64, 32, exception);

  /* Build a DrawInfo that points its font at our fuzzed Type1 program. */
  DrawInfo *draw_info = CloneDrawInfo(image_info, (DrawInfo *) NULL);
  if (draw_info == (DrawInfo *) NULL)
    {
      image = DestroyImage(image);
      image_info = DestroyImageInfo(image_info);
      exception = DestroyExceptionInfo(exception);
      (void) remove(font_path);
      free(font_path);
      return 0;
    }

  (void) CloneString(&draw_info->font, font_path);
  (void) CloneString(&draw_info->text,
    "abc\nABC\n0123456789");   /* multiline to exercise GetMultilineTypeMetrics */

  /* Entry point #1 (new chain): GetMultilineTypeMetrics -> GetTypeMetrics
     -> RenderType -> RenderFreetype -> FT_Open_Face -> parse_charstrings. */
  TypeMetric metrics_a;
  (void) memset(&metrics_a, 0, sizeof(metrics_a));
  MagickBooleanType ok_a =
    GetMultilineTypeMetrics(image, draw_info, &metrics_a, exception);

  /* Entry point #2 (new chain): single-line GetTypeMetrics, run twice for an
     idempotence oracle. Same font + same text must yield same metrics. */
  DrawInfo *single = CloneDrawInfo(image_info, draw_info);
  if (single != (DrawInfo *) NULL)
    {
      (void) CloneString(&single->text, "AaBbCc");

      TypeMetric m1, m2;
      (void) memset(&m1, 0, sizeof(m1));
      (void) memset(&m2, 0, sizeof(m2));

      MagickBooleanType r1 = GetTypeMetrics(image, single, &m1, exception);
      MagickBooleanType r2 = GetTypeMetrics(image, single, &m2, exception);

      if (r1 != MagickFalse && r2 != MagickFalse)
        {
          /* [oracle:metrics-idempotence] Measuring the same glyph string with
             the same font twice must give identical geometry. A drift here is
             a state-leak / uninitialised-read style bug that never trips ASan. */
          if (m1.width != m2.width || m1.height != m2.height ||
              m1.ascent != m2.ascent || m1.descent != m2.descent)
            {
              fprintf(stderr,
                "[oracle:metrics-idempotence] width %g/%g height %g/%g "
                "ascent %g/%g descent %g/%g\n",
                m1.width, m2.width, m1.height, m2.height,
                m1.ascent, m2.ascent, m1.descent, m2.descent);
              abort();
            }

          /* [oracle:metrics-finite] Any correct implementation yields finite,
             non-negative width/height for a non-empty string. NaN/Inf here
             means the parser handed garbage up through the metric computation
             rather than failing cleanly. */
          if (m1.width != m1.width || m1.height != m1.height ||   /* NaN */
              m1.width < 0.0 || m1.height < 0.0)
            {
              fprintf(stderr,
                "[oracle:metrics-finite] non-finite/negative metric "
                "width=%g height=%g\n", m1.width, m1.height);
              abort();
            }
        }

      single = DestroyDrawInfo(single);
    }

  /* Entry point #3 (new chain): AnnotateImage -> RenderType -> RenderFreetype,
     the render (not metric) branch of the same region. */
  if (ok_a != MagickFalse)
    {
      DrawInfo *annot = CloneDrawInfo(image_info, draw_info);
      if (annot != (DrawInfo *) NULL)
        {
          (void) CloneString(&annot->geometry, "+2+16");
          (void) CloneString(&annot->text, "Xx9");
          (void) AnnotateImage(image, annot, exception);
          annot = DestroyDrawInfo(annot);
        }
    }

  draw_info = DestroyDrawInfo(draw_info);
  image = DestroyImage(image);
  image_info = DestroyImageInfo(image_info);
  exception = DestroyExceptionInfo(exception);

  (void) remove(font_path);
  free(font_path);
  return 0;
}