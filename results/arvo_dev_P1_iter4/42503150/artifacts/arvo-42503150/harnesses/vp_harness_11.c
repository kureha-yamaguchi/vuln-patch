#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include "MagickWand/MagickWand.h"

/* One-time library init. */
static int g_init = 0;

static void ensure_init(void)
{
    if (!g_init) {
        MagickWandGenesis();
        g_init = 1;
    }
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    ensure_init();

    if (size < 4)
        return 0;

    /*
     * Carve the controlling field: the declared array element count for the
     * numeric-array keyword (/BlueValues).  Give libFuzzer the whole range so
     * it can inflate the count far beyond the actual bytes present, driving
     * t1_load_keyword to iterate/copy past the mapped buffer.
     */
    uint32_t declared_count = (uint32_t)data[0]
                            | ((uint32_t)data[1] << 8)
                            | ((uint32_t)data[2] << 16)
                            | ((uint32_t)data[3] << 24);
    const uint8_t *payload = data + 4;
    size_t payload_len = size - 4;

    /*
     * Build a Type 1 PFA font container in the harness.  Fixed magic/header
     * makes FreeType take the Type 1 branch (T1_Face_Init -> T1_Open_Face ->
     * parse_dict -> t1_load_keyword).  The /BlueValues keyword is a numeric
     * array handled via t1_load_keyword's field descriptors; we declare an
     * element count larger than the data actually present so the same unchecked
     * trust that drives parse_charstrings is exercised here.
     *
     * The fuzzer owns the array contents and (indirectly) the count.
     */
    char hdr[512];
    int hlen = snprintf(hdr, sizeof(hdr),
        "%%!PS-AdobeFont-1.0: Fuzz 001.000\n"
        "/FontType 1 def\n"
        "/FontMatrix [0.001 0 0 0.001 0 0] readonly def\n"
        "/Encoding StandardEncoding def\n"
        "/FontBBox {0 0 1000 1000} readonly def\n"
        "/Private 10 dict dup begin\n"
        "/BlueValues [ %u", (unsigned)declared_count);
    if (hlen < 0 || (size_t)hlen >= sizeof(hdr))
        return 0;

    const char *tail =
        " ] def\n"
        "/OtherBlues [ ] def\n"
        "/MinFeature {16 16} def\n"
        "/password 5839 def\n"
        "/CharStrings 1 dict dup begin\n"
        "/.notdef { } def\n"
        "end end\n";

    size_t total = (size_t)hlen + payload_len + strlen(tail) + 1;
    char *font = (char *)malloc(total);
    if (font == NULL)
        return 0;

    size_t off = 0;
    memcpy(font + off, hdr, (size_t)hlen);
    off += (size_t)hlen;
    /* Splice fuzz bytes into the array body (space-separated-ish numbers). */
    memcpy(font + off, payload, payload_len);
    off += payload_len;
    memcpy(font + off, tail, strlen(tail));
    off += strlen(tail);
    font[off] = '\0';

    /* Write to a temp file so draw_info->font can point at it by path. */
    char path[] = "/tmp/t1load_h3_XXXXXX";
    int fd = mkstemp(path);
    if (fd < 0) {
        free(font);
        return 0;
    }
    ssize_t w = write(fd, font, off);
    close(fd);
    free(font);
    if (w < 0 || (size_t)w != off) {
        unlink(path);
        return 0;
    }

    /*
     * NEW ROUTE: drive the parse via a DrawingWand's DrawGetTypeMetrics, which
     * calls GetTypeMetrics -> RenderType -> RenderFreetype -> FT_Open_Face.
     * No accepted harness uses NewDrawingWand / DrawSetFont / DrawGetTypeMetrics
     * together on an attacker-controlled Type 1 font opened by path.
     */
    MagickWand *mw = NewMagickWand();
    if (mw == NULL) {
        unlink(path);
        return 0;
    }

    PixelWand *bg = NewPixelWand();
    if (bg != NULL)
        PixelSetColor(bg, "white");

    /* Need an image for metrics rendering context. */
    if (MagickNewImage(mw, 64, 64, bg) != MagickFalse) {
        DrawingWand *dw = NewDrawingWand();
        if (dw != NULL) {
            /* Point the font at our attacker-controlled Type 1 blob by path. */
            DrawSetFont(dw, path);
            DrawSetFontSize(dw, 18.0);

            TypeMetric metrics;
            memset(&metrics, 0, sizeof(metrics));

            /* This drives the Type 1 parse through t1_load_keyword. */
            (void) DrawGetTypeMetrics(dw, "AgleHj 0123", MagickFalse, &metrics);

            /* Exercise the ignore_newlines variant as a second metrics pass. */
            (void) DrawGetTypeMetrics(dw, "multi\nline\ntext", MagickTrue,
                &metrics);

            DestroyDrawingWand(dw);
        }
    }

    if (bg != NULL)
        DestroyPixelWand(bg);
    DestroyMagickWand(mw);
    unlink(path);
    return 0;
}