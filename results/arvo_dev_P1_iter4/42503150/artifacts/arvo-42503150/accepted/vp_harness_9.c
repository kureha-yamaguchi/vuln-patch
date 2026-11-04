#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include <MagickWand/MagickWand.h>

/* One-time library init. */
static int g_init = 0;

static void ensure_init(void)
{
    if (!g_init) {
        MagickWandGenesis();
        g_init = 1;
    }
}

/*
 * H2 route: build a Type 1 PFA font whose /Subrs and /Encoding (and
 * /CharStrings) count tokens are carved directly from the fuzz input, so the
 * dictionary parser (parse_dict / t1_load_keyword) sees declared counts that
 * may be far larger than the remaining bytes in the stream.
 *
 * Reach it through a route no accepted harness takes: the MagickWand
 * DrawingWand API -> DrawGetTypeMetrics -> GetTypeMetrics -> RenderType ->
 * RenderFreetype -> FT_Open_Face -> T1_Open_Face -> parse_dict.
 */
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    ensure_init();

    if (size < 8)
        return 0;

    /* Carve three controlling count tokens from the first bytes.  Give the
       fuzzer the whole range: build ASCII integers out of the input bytes
       without clamping to "safe" values. */
    unsigned int subrs_count =
        ((unsigned int)data[0] << 8 | data[1]);
    unsigned int enc_count =
        ((unsigned int)data[2] << 8 | data[3]);
    unsigned int charstrings_count =
        ((unsigned int)data[4] << 8 | data[5]);

    /* Scale a couple of them up so the declared count can exceed the actual
       file size, matching the PoC's "4333 vs 43 bytes" shape. */
    unsigned long big_subrs =
        (unsigned long)subrs_count * 101UL + (unsigned long)data[6];
    unsigned long big_enc =
        (unsigned long)enc_count * 97UL + (unsigned long)data[7];
    unsigned long big_cs =
        (unsigned long)charstrings_count;

    /* The remaining bytes are fuzzer-owned payload spliced into the body. */
    const uint8_t *payload = data + 8;
    size_t payload_len = size - 8;

    /* Assemble the PFA font blob.  Fixed magic/header makes FreeType take the
       Type 1 branch; the count tokens are the attacker-controlled fields. */
    char head[512];
    int hn = snprintf(head, sizeof(head),
        "%%!PS-AdobeFont-1.0: FuzzFont 001.001\n"
        "/FontType 1 def\n"
        "/FontMatrix [0.001 0 0 0.001 0 0] def\n"
        "/Encoding %lu array\n"
        "dup 0 /space put\n"
        "readonly def\n"
        "/Private 10 dict dup begin\n"
        "/Subrs %lu array\n"
        "dup 0 15 RD ",
        big_enc, big_subrs);

    if (hn < 0)
        return 0;
    if ((size_t)hn >= sizeof(head))
        hn = (int)sizeof(head) - 1;

    char mid[256];
    int mn = snprintf(mid, sizeof(mid),
        " NP\n"
        "/CharStrings %lu dict dup begin\n"
        "/space 10 RD ",
        big_cs);
    if (mn < 0)
        return 0;
    if ((size_t)mn >= sizeof(mid))
        mn = (int)sizeof(mid) - 1;

    const char *tail =
        " ND\n"
        "end\n"
        "end\n"
        "readonly put\n"
        "dup/FontName get exch definefont pop\n"
        "mark currentfile closefile\n";
    size_t tn = strlen(tail);

    size_t total = (size_t)hn + payload_len + (size_t)mn + payload_len + tn;
    unsigned char *blob = (unsigned char *)malloc(total ? total : 1);
    if (blob == NULL)
        return 0;

    size_t off = 0;
    memcpy(blob + off, head, (size_t)hn);           off += (size_t)hn;
    memcpy(blob + off, payload, payload_len);        off += payload_len;
    memcpy(blob + off, mid, (size_t)mn);             off += (size_t)mn;
    memcpy(blob + off, payload, payload_len);        off += payload_len;
    memcpy(blob + off, tail, tn);                    off += tn;

    /* FT_Open_Face uses FT_OPEN_PATHNAME, so the font must live on disk and
       draw_info->font must point at it.  Write a unique temp file. */
    char fontpath[64];
    snprintf(fontpath, sizeof(fontpath), "/tmp/h2font_%d.pfa", (int)getpid());

    FILE *fp = fopen(fontpath, "wb");
    if (fp == NULL) {
        free(blob);
        return 0;
    }
    fwrite(blob, 1, off, fp);
    fclose(fp);
    free(blob);

    /* NEW ROUTE: MagickWand DrawingWand -> DrawGetTypeMetrics.
       This public entry point is not called by any accepted harness. */
    MagickWand *mw = NewMagickWand();
    if (mw == NULL) {
        unlink(fontpath);
        return 0;
    }

    /* A tiny canvas so metric rendering has an image context. */
    PixelWand *bg = NewPixelWand();
    if (bg != NULL)
        PixelSetColor(bg, "white");
    if (MagickNewImage(mw, 32, 32, bg) == MagickFalse) {
        if (bg) bg = DestroyPixelWand(bg);
        mw = DestroyMagickWand(mw);
        unlink(fontpath);
        return 0;
    }

    DrawingWand *dw = NewDrawingWand();
    if (dw == NULL) {
        if (bg) bg = DestroyPixelWand(bg);
        mw = DestroyMagickWand(mw);
        unlink(fontpath);
        return 0;
    }

    /* Point the font at our attacker-controlled Type 1 blob. */
    (void) DrawSetFont(dw, fontpath);
    (void) DrawSetFontSize(dw, 12.0);

    /* Drive the Type 1 dictionary parse through the new route.  This reaches
       parse_dict / t1_load_keyword with the oversized count tokens. */
    TypeMetric metrics;
    memset(&metrics, 0, sizeof(metrics));
    (void) DrawGetTypeMetrics(dw, "Hg", MagickFalse, &metrics);

    /* Also exercise the ignore_newlines==MagickTrue path (multiline metrics)
       on the fly to vary the internal call shape. */
    memset(&metrics, 0, sizeof(metrics));
    (void) DrawGetTypeMetrics(dw, "A\nB", MagickTrue, &metrics);

    dw = DestroyDrawingWand(dw);
    if (bg) bg = DestroyPixelWand(bg);
    mw = DestroyMagickWand(mw);
    unlink(fontpath);

    return 0;
}