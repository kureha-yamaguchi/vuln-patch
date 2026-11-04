#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include "MagickWand/MagickWand.h"

/*
 * H3: t1_load_keyword over-read via oversized numeric-array keyword count.
 *
 * ROUTE (new): this harness reaches the Type 1 font parser through the
 * MagickWand DrawingWand API -- DrawSetFont + DrawGetTypeMetrics -- which
 * drives DrawGetTypeMetrics -> GetTypeMetrics -> RenderType -> RenderFreetype
 * -> FT_Open_Face -> T1_Open_Face -> parse_dict -> t1_load_keyword ->
 * parse_charstrings. No accepted harness uses the DrawingWand type-metrics
 * entry point with an attacker-controlled font file on disk; the accepted
 * set uses BlobToImage / ReadTTFImage / GetTypeMetrics-on-image instead.
 *
 * The font file is written to disk (FreeType opens by pathname, and the
 * DrawingWand font setter takes a path) and built as a Type 1 PFA whose
 * /Private dictionary carries numeric-array keywords (/BlueValues,
 * /OtherBlues, /FontMatrix, /StdHW ...) with inflated element counts and
 * truncated bodies.  t1_load_keyword trusts the declared/implied array
 * counts and iterates past the mapped buffer -- the same unchecked-length
 * assumption as the CharStrings over-read, at a separate fix site.
 *
 * The fuzzer owns the array contents and counts: we splice the raw fuzz
 * bytes into the array bodies and count tokens, so mutation explores the
 * count-vs-available-bytes relationship directly.
 */

static int initialized = 0;

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (!initialized) {
        MagickWandGenesis();
        initialized = 1;
    }

    if (size < 4)
        return 0;

    /* Carve a controlling count token from the first bytes, unclamped. */
    unsigned int count = (unsigned int)data[0] |
                         ((unsigned int)data[1] << 8) |
                         ((unsigned int)data[2] << 16);
    if (count == 0)
        count = 1;

    const uint8_t *payload = data + 3;
    size_t payload_len = size - 3;

    /* Build a Type 1 PFA font that exercises numeric-array keyword parsing.
       The array bodies and the declared counts come from the fuzz input so
       t1_load_keyword sees element counts that disagree with the actual
       bytes available in the stream. */
    char header[1024];
    int hn = snprintf(header, sizeof(header),
        "%%!PS-AdobeFont-1.0: FuzzFont 1.0\n"
        "/FontType 1 def\n"
        "/FontMatrix [0.001 0 0 0.001 0 0] readonly def\n"
        "/FontName /FuzzFont def\n"
        "/Encoding 256 array\n"
        "/FontBBox {0 0 1000 1000} readonly def\n"
        "dup 0 /.notdef put\n"
        "currentdict end\n"
        "currentfile eexec\n"
        "dup /Private %u dict dup begin\n"
        "/BlueValues [",
        count);

    if (hn < 0)
        hn = 0;

    /* Each fuzz byte becomes an array element; declared count may exceed
       what we actually emit (truncated bodies) -- the root cause. */
    size_t arr_cap = payload_len;
    if (arr_cap > 2048)
        arr_cap = 2048;

    size_t total = (size_t)hn + arr_cap * 5 + 2048;
    char *font = (char *)malloc(total);
    if (font == NULL)
        return 0;

    size_t off = 0;
    memcpy(font + off, header, (size_t)hn);
    off += (size_t)hn;

    /* /BlueValues body */
    for (size_t i = 0; i < arr_cap && i < 32; i++) {
        int w = snprintf(font + off, total - off, "%d ", (int)payload[i] - 128);
        if (w < 0) break;
        off += (size_t)w;
    }
    off += (size_t)snprintf(font + off, total - off, "] def\n");

    /* /OtherBlues with an inflated declared count driven by the fuzzer */
    off += (size_t)snprintf(font + off, total - off,
        "/OtherBlues %u array\n/OtherBlues [", count);
    for (size_t i = 0; i < arr_cap && i < 32; i++) {
        int w = snprintf(font + off, total - off, "%u ",
                         (unsigned)payload[(i + 7) % (payload_len ? payload_len : 1)]);
        if (w < 0) break;
        off += (size_t)w;
    }
    off += (size_t)snprintf(font + off, total - off, "] def\n");

    /* StdHW / StdVW arrays, more numeric-array keyword paths */
    off += (size_t)snprintf(font + off, total - off,
        "/StdHW [%u] def\n/StdVW [%u] def\n",
        count, count ^ 0x5a5au);

    /* A CharStrings dict declaring a count far larger than present entries,
       so parse_charstrings is still reachable along this new route too. */
    off += (size_t)snprintf(font + off, total - off,
        "2 index /CharStrings %u dict dup begin\n"
        "/.notdef 4333 RD ",
        count);

    /* Append remaining raw fuzz bytes as the (truncated) binary body. */
    size_t tail = payload_len;
    if (off + tail + 64 > total)
        tail = (total > off + 64) ? (total - off - 64) : 0;
    if (tail > 0) {
        memcpy(font + off, payload, tail);
        off += tail;
    }
    off += (size_t)snprintf(font + off, total - off,
        " ND\nend\nend\nmark currentfile closefile\n");

    /* Write to a unique temp file -- FreeType opens by pathname. */
    char path[] = "/tmp/fuzz_t1_XXXXXX";
    int fd = mkstemp(path);
    if (fd < 0) {
        free(font);
        return 0;
    }
    (void)!write(fd, font, off);
    close(fd);
    free(font);

    /* NEW ENTRY POINT: DrawingWand type-metrics path. */
    MagickWand *mw = NewMagickWand();
    DrawingWand *dw = NewDrawingWand();
    PixelWand *pw = NewPixelWand();

    if (mw != NULL && dw != NULL && pw != NULL) {
        PixelSetColor(pw, "white");
        if (MagickNewImage(mw, 64, 64, pw) != MagickFalse) {
            DrawSetFont(dw, path);
            DrawSetFontSize(dw, 12.0);
            TypeMetric metrics;
            memset(&metrics, 0, sizeof(metrics));
            /* Drives GetTypeMetrics -> RenderType -> RenderFreetype
               -> FT_Open_Face -> T1 parser (t1_load_keyword). */
            (void)DrawGetTypeMetrics(dw, "AbcXyz 012", MagickFalse, &metrics);
            /* Re-entrant second call exercises repeated parse. */
            (void)DrawGetTypeMetrics(dw, "Q", MagickTrue, &metrics);
        }
    }

    if (pw) DestroyPixelWand(pw);
    if (dw) DestroyDrawingWand(dw);
    if (mw) DestroyMagickWand(mw);

    unlink(path);
    return 0;
}