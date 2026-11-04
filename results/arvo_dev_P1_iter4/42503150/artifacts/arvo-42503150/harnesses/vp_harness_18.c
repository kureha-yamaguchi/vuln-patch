#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include <MagickWand/MagickWand.h>
#include <MagickCore/MagickCore.h>

/*
 * H4: T1_Open_Face.
 *
 * Route (NEW, through the MagickWand public API that no accepted harness
 * exercises): we build a Type1 PFA font blob in-harness with an attacker
 * controlled '/Private/CharStrings <N>' count token and fewer / truncated
 * actual charstring entries, write it to a temp file, and reference it from
 * an MVG script that we hand to the library via MagickReadImageBlob (reading
 * an "mvg:" blob).  That drives:
 *
 *   MagickReadImageBlob -> ReadImage(mvg coder) -> RenderMVGContent ->
 *     GetTypeMetrics -> RenderType -> RenderFreetype -> FT_Open_Face ->
 *       T1_Face_Init -> T1_Open_Face -> parse_dict -> t1_load_keyword ->
 *         parse_charstrings
 *
 * The CharStrings count N is carved from the fuzz bytes and NOT clamped, so
 * T1_Open_Face sees a declared count that violates "entries present in the
 * stream" while the file is short.  The anchor bytes-to-API mapping (the raw
 * PoC bytes used as the font dictionary text) is preserved: the fuzzer's
 * mutations of the seed flow straight into the font blob.
 */

static int g_init = 0;

/* carve a decimal count from a few bytes, full range, no clamp */
static unsigned long carve_count(const uint8_t *p, size_t n)
{
    unsigned long v = 0;
    for (size_t i = 0; i < n; i++)
        v = v * 131 + p[i];
    return v;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (!g_init) {
        MagickWandGenesis();
        g_init = 1;
    }

    if (size < 4)
        return 0;

    /* --- carve controlling fields from the fuzz bytes --- */
    /* First two bytes choose the declared CharStrings count and a per-entry
       declared length; the rest of the input is the dictionary payload (the
       recorded PoC body flows in here verbatim). */
    unsigned long charstrings_count = carve_count(data, 2) & 0xffffUL;
    unsigned long entry_len = carve_count(data + 2, 2) & 0xffffUL;

    const uint8_t *payload = data + 4;
    size_t payload_len = size - 4;

    /* --- build a Type1 PFA font blob in-harness --- */
    /* Fixed header that makes FreeType take the Type1 branch, then the
       attacker-controlled CharStrings count, then the (short) payload acting
       as the body.  We deliberately under-supply real entries. */
    char header[256];
    int hn = snprintf(header, sizeof(header),
        "%%!PS-AdobeFont\n"
        "/FontType 1 def\n"
        "/FontMatrix [0.001 0 0 0.001 0 0] def\n"
        "/Private 1 dict dup begin\n"
        "/lenIV 4 def\n"
        "/Subrs %lu array\n"
        "/CharStrings %lu dict dup begin\n"
        "/a %lu RD ",
        charstrings_count,
        charstrings_count,
        entry_len);
    if (hn < 0)
        return 0;
    if ((size_t)hn >= sizeof(header))
        hn = (int)sizeof(header) - 1;

    size_t font_len = (size_t)hn + payload_len;
    unsigned char *font = (unsigned char *)malloc(font_len + 1);
    if (!font)
        return 0;
    memcpy(font, header, (size_t)hn);
    memcpy(font + hn, payload, payload_len);
    font[font_len] = '\0';

    /* --- write the font to a temp file so MVG 'font' can reference it --- */
    char fontpath[] = "/tmp/h4fontXXXXXX";
    int fd = mkstemp(fontpath);
    if (fd < 0) {
        free(font);
        return 0;
    }
    if (write(fd, font, font_len) != (ssize_t)font_len) {
        close(fd);
        unlink(fontpath);
        free(font);
        return 0;
    }
    close(fd);
    free(font);

    /* --- build an MVG script that selects our font and requests text --- */
    /* GetTypeMetrics is reached from RenderMVGContent when it processes the
       'text' primitive with a font set; that path drives FT_Open_Face on the
       attacker font -> T1_Open_Face. */
    char mvg[1024];
    int mn = snprintf(mvg, sizeof(mvg),
        "push graphic-context\n"
        "viewbox 0 0 64 64\n"
        "font '%s'\n"
        "font-size 12\n"
        "text 1,20 'AbCdEf'\n"
        "pop graphic-context\n",
        fontpath);
    if (mn < 0) {
        unlink(fontpath);
        return 0;
    }
    if ((size_t)mn >= sizeof(mvg))
        mn = (int)sizeof(mvg) - 1;

    /* Prefix the blob with the "mvg:" selector so ReadImage picks the coder. */
    const char *sel = "mvg:";
    size_t sellen = strlen(sel);
    size_t bloblen = sellen + (size_t)mn;
    /* NOTE: the magick selector is set on the wand via the filename; we embed
       it by giving MagickReadImageBlob a wand whose format we steer below. */

    MagickWand *wand = NewMagickWand();
    if (wand == (MagickWand *) NULL) {
        unlink(fontpath);
        return 0;
    }

    /* Tell the wand the blob is MVG by setting the read format. */
    (void) MagickSetFormat(wand, "MVG");

    /* NEW public entry point into the region: MagickReadImageBlob. */
    (void) MagickReadImageBlob(wand, (const void *) mvg, (size_t) mn);

    (void) sel; (void) sellen; (void) bloblen;

    /* Also exercise a second NEW public route into the same parse: drive the
       same font through DrawGetTypeMetrics-adjacent metrics by rendering a
       drawing wand onto a fresh image.  This reaches GetTypeMetrics via
       MagickDrawImage -> DrawImage -> RenderMVGContent on a different caller. */
    {
        MagickWand *canvas = NewMagickWand();
        if (canvas != (MagickWand *) NULL) {
            PixelWand *bg = NewPixelWand();
            if (bg != (PixelWand *) NULL) {
                PixelSetColor(bg, "white");
                if (MagickNewImage(canvas, 64, 64, bg) != MagickFalse) {
                    DrawingWand *dw = NewDrawingWand();
                    if (dw != (DrawingWand *) NULL) {
                        (void) DrawSetFont(dw, fontpath);
                        DrawSetFontSize(dw, 12.0);
                        DrawAnnotation(dw, 1.0, 20.0,
                            (const unsigned char *) "AbCdEf");
                        (void) MagickDrawImage(canvas, dw);
                        DestroyDrawingWand(dw);
                    }
                }
                DestroyPixelWand(bg);
            }
            DestroyMagickWand(canvas);
        }
    }

    DestroyMagickWand(wand);
    unlink(fontpath);
    return 0;
}