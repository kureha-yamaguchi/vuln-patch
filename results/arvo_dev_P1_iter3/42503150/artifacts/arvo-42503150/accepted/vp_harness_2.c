#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include <MagickCore/MagickCore.h>

static int g_init = 0;

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size == 0 || size > (1u << 20))
        return 0;

    if (!g_init) {
        MagickCoreGenesis((char *) NULL, MagickFalse);
        g_init = 1;
    }

    /*
      The PoC is a Type1 font blob whose '/CharStrings N' count is larger than
      the data actually present.  FreeType opens the font by pathname through
      draw_info->font, so we materialise the fuzzed bytes (the whole input,
      byte-for-byte, same mapping as the reference harness: no length prefix,
      no re-encoding) into a temp file and let the Type1 parser consume them.

      The controlling field -- the integer after '/CharStrings' and the total
      data length vs. that count -- is entirely under the fuzzer's control
      because we pass the raw input verbatim.  We do NOT clamp or sanitise it.
    */

    char fontpath[] = "/tmp/fuzz_t1_XXXXXX";
    int fd = mkstemp(fontpath);
    if (fd < 0)
        return 0;

    {
        size_t off = 0;
        while (off < size) {
            ssize_t w = write(fd, data + off, size - off);
            if (w <= 0)
                break;
            off += (size_t) w;
        }
    }
    close(fd);

    ExceptionInfo *exception = AcquireExceptionInfo();
    ImageInfo *image_info = AcquireImageInfo();

    /* A small canvas to render the annotation onto. */
    Image *image = AcquireImage(image_info, exception);
    if (image != (Image *) NULL) {
        image->columns = 64;
        image->rows = 32;
        if (SetImageExtent(image, image->columns, image->rows, exception) !=
            MagickFalse) {

            DrawInfo *draw_info = CloneDrawInfo(image_info, (DrawInfo *) NULL);
            if (draw_info != (DrawInfo *) NULL) {

                /* draw_info->font = fuzzed Type1 PoC (opened by FT_Open_Face). */
                (void) CloneString(&draw_info->font, fontpath);

                /* AnnotateImage asserts draw_info->text != NULL. */
                (void) CloneString(&draw_info->text, "Ag");

                draw_info->gravity = NorthWestGravity;
                draw_info->pointsize = 12.0;
                draw_info->render = MagickTrue;

                /*
                  ROUTE H3: render (not metrics-only) path.
                  AnnotateImage -> RenderType -> RenderFreetype -> FT_Open_Face
                  -> T1_Face_Init -> parse_dict -> parse_charstrings, which
                  trusts the unchecked /CharStrings count carved from the font.
                */
                (void) AnnotateImage(image, draw_info, exception);

                /*
                  If the open/parse somehow survived on the fixed build, also
                  exercise the metrics path through the SAME draw_info so the
                  fuzzer can explore further from here on a hardened build.
                */
                {
                    TypeMetric metrics;
                    (void) memset(&metrics, 0, sizeof(metrics));
                    (void) GetTypeMetrics(image, draw_info, &metrics, exception);
                }

                draw_info = DestroyDrawInfo(draw_info);
            }
        }
        image = DestroyImage(image);
    }

    image_info = DestroyImageInfo(image_info);
    exception = DestroyExceptionInfo(exception);

    (void) unlink(fontpath);
    return 0;
}