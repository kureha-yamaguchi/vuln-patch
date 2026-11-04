#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include "MagickWand/MagickWand.h"

/*
 * H3 route: reach t1_load_keyword / parse_charstrings through the
 * MagickWand DrawingWand text-metrics path:
 *    DrawGetTypeMetrics -> GetTypeMetrics -> RenderType -> RenderFreetype
 *    -> FT_Open_Face -> T1_Face_Init -> T1_Open_Face -> parse_dict
 *    -> t1_load_keyword -> parse_charstrings
 *
 * This is a distinct public entry point (DrawGetTypeMetrics, via a
 * DrawingWand) from the BlobToImage / ReadTTFImage / GetTypeMetrics
 * routes the accepted harnesses already use.
 *
 * The fuzzer owns the full font blob (data,size). We prepend a Type 1
 * PFA header so the FreeType Type1 driver claims the file, then splice
 * the fuzz bytes directly after it so the mutator controls the
 * CharStrings count and the numeric-array keyword counts
 * (/BlueValues, /OtherBlues, etc.) without any clamping.
 */

static int initialized = 0;

/* Minimal Type 1 PFA scaffold that routes into the Type1 parser.
   The fuzz bytes are appended so mutations drive the unchecked
   count/length tokens inside /Private, /CharStrings and the numeric
   array keywords. */
static const char t1_header[] =
    "%!PS-AdobeFont-1.0: FuzzFont 001.000\n"
    "/FontType 1 def\n"
    "/FontMatrix [0.001 0 0 0.001 0 0] readonly def\n"
    "/FontName /FuzzFont def\n"
    "/Encoding 256 array\n"
    "0 1 255 {1 index exch /.notdef put} for\n"
    "readonly def\n"
    "/FontBBox {0 0 1000 1000} readonly def\n"
    "currentdict end\n"
    "dup /Private 16 dict dup begin\n";

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (!initialized) {
        MagickWandGenesis();
        initialized = 1;
    }

    if (size < 1)
        return 0;

    /* Build the font blob: fixed Type1 header + fuzzer-owned tail.
       The tail is where the attacker-controlled numeric tokens live:
       /BlueValues [ ... ], /CharStrings N, RD <len> binary, etc. */
    size_t hdr_len = sizeof(t1_header) - 1;
    size_t total = hdr_len + size;
    char *font = (char *) malloc(total + 1);
    if (font == NULL)
        return 0;
    memcpy(font, t1_header, hdr_len);
    memcpy(font + hdr_len, data, size);
    font[total] = '\0';

    /* DrawGetTypeMetrics wants a font file path. Write the blob to a
       temp file and point the drawing wand at it. We must give the
       library a real on-disk font because FreeType opens it by
       pathname (FT_OPEN_PATHNAME) in RenderFreetype. */
    char tmpl[] = "/tmp/fuzzt1_XXXXXX";
    int fd = mkstemp(tmpl);
    if (fd < 0) {
        free(font);
        return 0;
    }
    {
        size_t off = 0;
        while (off < total) {
            ssize_t w = write(fd, font + off, total - off);
            if (w <= 0)
                break;
            off += (size_t) w;
        }
    }
    close(fd);
    free(font);

    DrawingWand *dwand = NewDrawingWand();
    if (dwand == (DrawingWand *) NULL) {
        unlink(tmpl);
        return 0;
    }

    /* Select the attacker-controlled Type 1 font. DrawSetFont records
       the pathname; the actual parse happens inside DrawGetTypeMetrics
       when it clones a DrawInfo and calls GetTypeMetrics. */
    (void) DrawSetFont(dwand, tmpl);
    (void) DrawSetFontSize(dwand, 18.0);

    /* Need an image to measure against. */
    MagickWand *mwand = NewMagickWand();
    if (mwand == (MagickWand *) NULL) {
        DestroyDrawingWand(dwand);
        unlink(tmpl);
        return 0;
    }

    PixelWand *bg = NewPixelWand();
    if (bg != (PixelWand *) NULL) {
        (void) PixelSetColor(bg, "white");
        (void) MagickNewImage(mwand, 64, 32, bg);
        DestroyPixelWand(bg);
    }

    /* Drive the parse: DrawGetTypeMetrics -> GetTypeMetrics ->
       RenderType -> RenderFreetype -> FT_Open_Face -> ... ->
       t1_load_keyword.  This is the new public route for this set. */
    TypeMetric metrics;
    memset(&metrics, 0, sizeof(metrics));
    (void) MagickDrawGetTypeMetrics(mwand, dwand,
        "That which does not destroy me makes me stronger.", &metrics);

    /* Also exercise the ignore-newlines (multiline) branch, a second
       internal path through RenderType off the same parsed font. */
    memset(&metrics, 0, sizeof(metrics));
    (void) MagickDrawGetTypeMetrics(mwand, dwand, "A\nB\nC", &metrics);

    DestroyMagickWand(mwand);
    DestroyDrawingWand(dwand);
    unlink(tmpl);
    return 0;
}