#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include <MagickCore/MagickCore.h>

/*
 * Root cause under test: parse_charstrings() in FreeType's Type1 loader
 * trusts an attacker-supplied count/length from the font's /CharStrings
 * dictionary and memcpy()s accordingly, segfaulting on a crafted PS font.
 *
 * The original crash was found by feeding the font bytes to the image
 * decoder (BlobToImage -> ReadImage -> ReadTTFImage -> DrawImage ->
 * GetTypeMetrics -> RenderType -> RenderFreetype -> FT_Open_Face).
 *
 * This harness reaches the SAME faulting frame (parse_charstrings) along a
 * DIFFERENT entry path: the public text-layout API GetTypeMetrics /
 * GetMultilineTypeMetrics, with the fuzzed font installed as draw_info->font.
 * That drives RenderType -> RenderFreetype -> FT_Open_Face on the font file
 * directly, bypassing the TTF coder entirely, so the stack to the fault
 * differs from the already-recorded path.
 *
 * Added metamorphic oracle [oracle:multiline_single]: for a single-line
 * text string (no embedded newline), GetMultilineTypeMetrics must return the
 * same width/height as GetTypeMetrics -- any correct implementation treats a
 * one-line string identically in both.  A divergence that is not a crash is
 * still a real defect no sanitizer reports.
 */

static int g_init = 0;

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 8)
        return 0;
    if (size > (1u << 20))
        return 0;

    if (!g_init) {
        MagickCoreGenesis("fuzz", MagickFalse);
        g_init = 1;
    }

    /* Write the fuzzed font bytes to a temp file verbatim (no re-encoding):
       draw_info->font expects a path to a font file, so the PoC's raw bytes
       land unchanged on disk and are parsed by FreeType's Type1 loader. */
    char fontpath[] = "/tmp/fuzzfontXXXXXX";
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
    Image *image = AcquireImage(image_info, exception);
    if (image == (Image *) NULL) {
        image_info = DestroyImageInfo(image_info);
        exception = DestroyExceptionInfo(exception);
        (void) remove(fontpath);
        return 0;
    }
    image->columns = 64;
    image->rows = 64;
    (void) SetImageExtent(image, image->columns, image->rows, exception);

    DrawInfo *draw_info = CloneDrawInfo(image_info, (DrawInfo *) NULL);
    if (draw_info == (DrawInfo *) NULL) {
        image = DestroyImage(image);
        image_info = DestroyImageInfo(image_info);
        exception = DestroyExceptionInfo(exception);
        (void) remove(fontpath);
        return 0;
    }

    /* Install the fuzzed file as the font -> RenderFreetype calls
       FT_Open_Face on this path -> parse_charstrings. */
    (void) CloneString(&draw_info->font, fontpath);

    /* Single-line text so the metamorphic relation below is well defined. */
    (void) CloneString(&draw_info->text, "Ag");

    TypeMetric single, multi;
    memset(&single, 0, sizeof(single));
    memset(&multi, 0, sizeof(multi));

    MagickBooleanType s_ok =
        GetTypeMetrics(image, draw_info, &single, exception);

    MagickBooleanType m_ok =
        GetMultilineTypeMetrics(image, draw_info, &multi, exception);

    /* Oracle: for a single-line string both entry points must agree.
       Only compare when BOTH succeeded (reject inputs the library refused,
       to avoid false positives on fonts it could not parse). */
    if (s_ok != MagickFalse && m_ok != MagickFalse) {
        double dw = single.width - multi.width;
        double dh = single.height - multi.height;
        if (dw < 0) dw = -dw;
        if (dh < 0) dh = -dh;
        /* Generous epsilon: rendering jitter is tiny, real divergence large. */
        const double eps = 1.0;
        if (dw > eps || dh > eps) {
            fprintf(stderr,
                "[oracle:multiline_single] single-line text metrics differ "
                "between GetTypeMetrics (w=%g h=%g) and "
                "GetMultilineTypeMetrics (w=%g h=%g)\n",
                single.width, single.height, multi.width, multi.height);
            abort();
        }
    }

    draw_info = DestroyDrawInfo(draw_info);
    image = DestroyImage(image);
    image_info = DestroyImageInfo(image_info);
    exception = DestroyExceptionInfo(exception);
    (void) remove(fontpath);

    return 0;
}