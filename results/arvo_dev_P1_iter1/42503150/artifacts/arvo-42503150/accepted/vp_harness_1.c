#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include <MagickCore/MagickCore.h>

/*
 * Root cause: parse_charstrings() in FreeType's Type1 loader trusts the
 * count value taken from the "/CharStrings N" (and "/Subrs N") dict entries
 * and dereferences/indexes memory sized from it without validating against the
 * actual data present in the font stream. ImageMagick reaches this code
 * whenever it needs font metrics/glyphs: it writes the user-supplied font
 * bytes to a temp file and passes it to FT_Open_Face() from RenderFreetype(),
 * which is reached from GetTypeMetrics()/AnnotateImage()/DrawImage().
 *
 * This harness takes the fuzzed bytes verbatim as a Type1 font (the recorded
 * PoC begins "%!PS-AdobeFont" with a "/CharStrings 2" entry), installs them as
 * the draw_info->font, and drives several public entry points that funnel into
 * RenderFreetype -> FT_Open_Face -> parse_charstrings. No bytes are re-encoded.
 */

static int initialized = 0;

static char *write_font_tempfile(const uint8_t *data, size_t size)
{
  char *name = (char *) malloc(L_tmpnam + 32);
  if (name == (char *) NULL)
    return (char *) NULL;
  /* Use mkstemp for a safe unique path. */
  char template[] = "/tmp/afontXXXXXX";
  int fd = mkstemp(template);
  if (fd < 0)
    {
      free(name);
      return (char *) NULL;
    }
  if (size > 0)
    {
      ssize_t w = write(fd, data, size);
      (void) w;
    }
  close(fd);
  strcpy(name, template);
  return name;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
  if (size == 0 || size > (1u << 20))
    return 0;

  if (!initialized)
    {
      MagickCoreGenesis("fuzz", MagickFalse);
      initialized = 1;
    }

  /* Write the fuzzed font bytes verbatim to a temp file so FreeType's
     FT_Open_Face (FT_OPEN_PATHNAME path in RenderFreetype) can parse them. */
  char *fontfile = write_font_tempfile(data, size);
  if (fontfile == (char *) NULL)
    return 0;

  ExceptionInfo *exception = AcquireExceptionInfo();

  /* A small canvas to annotate onto. */
  ImageInfo *image_info = AcquireImageInfo();
  Image *image = AcquireImage(image_info, exception);
  if (image != (Image *) NULL)
    {
      image->columns = 64;
      image->rows = 32;
      (void) SetImageExtent(image, image->columns, image->rows, exception);

      DrawInfo *draw_info = CloneDrawInfo(image_info, (DrawInfo *) NULL);
      if (draw_info != (DrawInfo *) NULL)
        {
          /* Point the draw_info at our Type1 font. RenderFreetype will
             ConstantString(draw_info->font) and FT_Open_Face it. */
          (void) CloneString(&draw_info->font, fontfile);
          (void) CloneString(&draw_info->text, "Aa0!");

          TypeMetric metrics;

          /* Route 1: GetTypeMetrics -> RenderType -> RenderFreetype ->
             FT_Open_Face -> parse_charstrings (exact crash call graph). */
          (void) memset(&metrics, 0, sizeof(metrics));
          (void) GetTypeMetrics(image, draw_info, &metrics, exception);

          /* Route 2: GetMultilineTypeMetrics -> GetTypeMetrics (sibling
             entry point into the same parse). */
          (void) memset(&metrics, 0, sizeof(metrics));
          (void) GetMultilineTypeMetrics(image, draw_info, &metrics, exception);

          /* Route 3: AnnotateImage -> RenderType -> RenderFreetype (render
             path rather than metrics-only path, exercising glyph loading
             which also walks CharStrings/Subrs). */
          (void) AnnotateImage(image, draw_info, exception);

          /* Route 4: re-entrant use — feed again through DrawImage via a
             primitive that invokes text rendering with the same font. */
          {
            DrawInfo *draw2 = CloneDrawInfo(image_info, draw_info);
            if (draw2 != (DrawInfo *) NULL)
              {
                (void) CloneString(&draw2->primitive,
                  "text 0,20 'Aa0'");
                (void) DrawImage(image, draw2, exception);
                draw2 = DestroyDrawInfo(draw2);
              }
          }

          draw_info = DestroyDrawInfo(draw_info);
        }
      image = DestroyImage(image);
    }

  image_info = DestroyImageInfo(image_info);
  exception = DestroyExceptionInfo(exception);

  (void) remove(fontfile);
  free(fontfile);

  return 0;
}