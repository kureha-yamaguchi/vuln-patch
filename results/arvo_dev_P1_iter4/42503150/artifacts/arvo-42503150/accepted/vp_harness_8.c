#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include "MagickCore/MagickCore.h"

/*
 * H1: drive attacker-controlled Type1 (PFA) font bytes into parse_charstrings
 * via a NEW route — FormatMagickCaption — which internally calls GetTypeMetrics
 * -> RenderType -> RenderFreetype -> FT_Open_Face -> ... -> parse_charstrings.
 *
 * The fuzz bytes become the font file content.  We emit a fixed Type1 PFA
 * header ('%!PS-AdobeFont' + '/Private/CharStrings ') and splice the fuzz bytes
 * (which own the CharStrings count token and everything after) so the parser
 * reads the unchecked count against a too-small stream.
 */

static int initialized = 0;

static void ensure_init(void)
{
    if (!initialized) {
        MagickCoreGenesis("fuzz", MagickFalse);
        initialized = 1;
    }
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    ensure_init();

    if (size < 1 || size > (1 << 20))
        return 0;

    /*
     * Build the Type1 PFA font container in-harness.  We prepend the magic/
     * header that makes FreeType take the Type1 branch, then let the fuzzer
     * own the CharStrings count token and following bytes.  We DO NOT clamp
     * the count — the whole point is that it may exceed the real stream size.
     */
    static const char hdr[] =
        "%!PS-AdobeFont\n"
        "/Private/CharStrings ";

    size_t hdrlen = sizeof(hdr) - 1;
    size_t fontlen = hdrlen + size;
    char *font = (char *) malloc(fontlen + 1);
    if (font == (char *) NULL)
        return 0;
    memcpy(font, hdr, hdrlen);
    memcpy(font + hdrlen, data, size);
    font[fontlen] = '\0';

    /*
     * Write the font blob to a temp file so draw_info->font can point at it.
     * FormatMagickCaption / GetTypeMetrics -> RenderFreetype opens the font
     * through FT_Open_Face(FT_OPEN_PATHNAME).
     */
    char fontpath[] = "/tmp/fuzzfontXXXXXX";
    int fd = mkstemp(fontpath);
    if (fd < 0) {
        free(font);
        return 0;
    }
    {
        size_t off = 0;
        while (off < fontlen) {
            ssize_t w = write(fd, font + off, fontlen - off);
            if (w <= 0)
                break;
            off += (size_t) w;
        }
    }
    close(fd);
    free(font);

    ExceptionInfo *exception = AcquireExceptionInfo();

    ImageInfo *image_info = AcquireImageInfo();
    CopyMagickString(image_info->filename, "xc:white", MagickPathExtent);

    Image *image = AcquireImage(image_info, exception);
    if (image == (Image *) NULL) {
        image_info = DestroyImageInfo(image_info);
        exception = DestroyExceptionInfo(exception);
        unlink(fontpath);
        return 0;
    }

    /* Give the canvas a real extent so caption layout has room to work. */
    image->columns = 128;
    image->rows = 64;
    (void) SetImageExtent(image, image->columns, image->rows, exception);

    DrawInfo *draw_info = CloneDrawInfo(image_info, (DrawInfo *) NULL);
    if (draw_info == (DrawInfo *) NULL) {
        image = DestroyImageList(image);
        image_info = DestroyImageInfo(image_info);
        exception = DestroyExceptionInfo(exception);
        unlink(fontpath);
        return 0;
    }

    /* Point the renderer at our attacker-controlled Type1 font file. */
    (void) CloneString(&draw_info->font, fontpath);

    /* Provide some text to lay out so metrics must actually be computed. */
    (void) CloneString(&draw_info->text, "Sibling");

    /*
     * NEW ROUTE: FormatMagickCaption (uncovered) splits/wraps a caption and
     * calls GetTypeMetrics internally, driving the Type1 parse along a caller
     * that none of the accepted harnesses exercise.
     */
    char *caption = AcquireString("The quick brown fox jumps over the lazy dog");
    TypeMetric metrics;
    (void) memset(&metrics, 0, sizeof(metrics));

    draw_info->pointsize = 18.0;

    (void) FormatMagickCaption(image, draw_info, MagickTrue, &metrics,
        &caption, exception);

    if (caption != (char *) NULL)
        caption = DestroyString(caption);

    /*
     * Also exercise the direct metrics entry on the same parsed state through
     * a second computation, so the font is parsed again (re-entrant use).
     */
    {
        TypeMetric metrics2;
        (void) memset(&metrics2, 0, sizeof(metrics2));
        (void) CloneString(&draw_info->text, "ABC\nDEF");
        (void) GetMultilineTypeMetrics(image, draw_info, &metrics2, exception);
    }

    draw_info = DestroyDrawInfo(draw_info);
    image = DestroyImageList(image);
    image_info = DestroyImageInfo(image_info);
    exception = DestroyExceptionInfo(exception);

    unlink(fontpath);
    return 0;
}