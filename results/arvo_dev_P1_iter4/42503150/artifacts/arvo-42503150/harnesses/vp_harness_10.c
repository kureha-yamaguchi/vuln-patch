#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include <MagickWand/MagickWand.h>

/*
 * H3: t1_load_keyword over-read via oversized numeric-array keyword count.
 *
 * Route (new, via MagickWand DrawingWand, not used as primary driver by
 * prior harnesses):
 *   DrawGetTypeMetrics -> GetTypeMetrics -> RenderType -> RenderFreetype
 *     -> FT_Open_Face -> T1_Face_Init -> T1_Open_Face -> parse_dict
 *     -> t1_load_keyword  (<-- target: trusts font-declared array counts)
 *
 * The harness emits a fixed Type1 PFA header/scaffold so the library takes
 * the Type1 branch, then splices the fuzz bytes into the dictionary body
 * (where /BlueValues, /OtherBlues, /FontMatrix and friends carry array
 * element counts the parser trusts without bounding to the stream).
 */

static int g_init = 0;

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (!g_init) {
        MagickWandGenesis();
        g_init = 1;
    }

    if (size == 0)
        return 0;
    if (size > (1u << 20))
        size = (1u << 20);

    /*
     * Build the Type1 PFA container in-harness: fixed magic + a /Private
     * dict opening, then the fuzzer-owned body.  The fuzzer starts "inside"
     * the right dialect; its mutations drive the array-count tokens that
     * t1_load_keyword reads (e.g. "/BlueValues [ ... ]").  We seed a
     * numeric-array keyword scaffold so the PoC-shaped and mutated inputs
     * naturally hit the keyword-count assumption.
     */
    static const char hdr[] =
        "%!PS-AdobeFont\n"
        "/FontType 1 def\n"
        "/FontMatrix [0.001 0 0 0.001 0 0] readonly def\n"
        "/Private 10 dict dup begin\n"
        "/BlueValues ";

    /* Full font blob = header + fuzz body. */
    size_t total = sizeof(hdr) - 1 + size;
    char *blob = (char *) malloc(total + 1);
    if (blob == NULL)
        return 0;
    memcpy(blob, hdr, sizeof(hdr) - 1);
    memcpy(blob + sizeof(hdr) - 1, data, size);
    blob[total] = '\0';

    /* Write the font to a temp file so draw_info->font can reference it. */
    char fontpath[] = "/tmp/fuzz_t1_XXXXXX";
    int fd = mkstemp(fontpath);
    if (fd < 0) {
        free(blob);
        return 0;
    }
    {
        size_t off = 0;
        while (off < total) {
            ssize_t w = write(fd, blob + off, total - off);
            if (w <= 0)
                break;
            off += (size_t) w;
        }
    }
    close(fd);
    free(blob);

    /*
     * Drive the Type1 parse through the DrawingWand public API.
     * DrawGetTypeMetrics calls GetTypeMetrics on a synthetic image, which
     * opens draw_info->font with FreeType -> reaches t1_load_keyword.
     */
    MagickWand *mw = NewMagickWand();
    if (mw == NULL) {
        unlink(fontpath);
        return 0;
    }

    PixelWand *bg = NewPixelWand();
    if (bg == NULL) {
        DestroyMagickWand(mw);
        unlink(fontpath);
        return 0;
    }
    PixelSetColor(bg, "white");

    if (MagickNewImage(mw, 64, 64, bg) != MagickFalse) {
        DrawingWand *dw = NewDrawingWand();
        if (dw != NULL) {
            /* Point the drawing wand at the attacker-controlled font. */
            DrawSetFont(dw, fontpath);
            DrawSetFontSize(dw, 12.0);

            TypeMetric metrics;
            memset(&metrics, 0, sizeof(metrics));

            /* New route into the touched region: this exercises the
               Type1 keyword parse along the DrawingWand path. */
            (void) DrawGetTypeMetrics(dw, "AbcdefgXYZ 0123", MagickFalse,
                                      &metrics);

            DestroyDrawingWand(dw);
        }
    }

    DestroyPixelWand(bg);
    DestroyMagickWand(mw);
    unlink(fontpath);
    return 0;
}