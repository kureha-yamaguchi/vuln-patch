#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <libexif/exif-data.h>
#include <libexif/exif-loader.h>

/*
 * H5: exif_mnote_data_pentax_load sibling route.
 *
 * Root cause: the Pentax/Casio MakerNote loader trusts the tag count and
 * per-entry offsets/sizes derived from the MakerNote bytes. datao = 6 + offset
 * is only guarded by CHECKOVERFLOW(datao, buf_size, 8); after the "AOC"/"QVC"
 * variant adjustment (datao += 6) and reading the tag count via
 * exif_get_short(buf + datao), the per-entry parse walks offset-controlled
 * regions that a crafted file can push past the buffer.
 *
 * We build a minimal Exif/TIFF container with IFD0 carrying a MakerNote tag
 * (0x927C) whose data begins with a Pentax/Casio variant marker ("AOC\0" or
 * "QVC\0") followed by fuzz-controlled order/count/entry bytes. We leave the
 * marker byte, byte-order bytes, tag count and entry layout under the fuzzer's
 * control (not clamped) so a mutated PoC can violate the length assumption.
 *
 * New route vs. existing harnesses: we drive the bytes in through
 * exif_loader_new / exif_loader_write / exif_loader_get_data (the
 * exif_loader_get_data -> exif_data_load_data chain) rather than
 * exif_data_new_from_data, and additionally use exif_mnote_data_ref /
 * exif_mnote_data_save on the parsed MakerNote state.
 */

static void put16le(unsigned char *p, uint16_t v) { p[0]=v&0xff; p[1]=(v>>8)&0xff; }
static void put32le(unsigned char *p, uint32_t v) {
    p[0]=v&0xff; p[1]=(v>>8)&0xff; p[2]=(v>>16)&0xff; p[3]=(v>>24)&0xff;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 8) return 0;

    /* Carve a few controlling fields from the front of the fuzz input.
     * These shape the Pentax MakerNote header that the loader trusts. */
    unsigned char ctrl0 = data[0];                      /* variant selector */
    unsigned char order_a = data[1];                    /* order byte 'I'/'M' */
    unsigned char order_b = data[2];                    /* order byte 'I'/'M' */
    uint16_t tcount = (uint16_t)(data[3] | (data[4] << 8)); /* raw tag count */
    unsigned char mnote_off = data[5];                  /* extra offset into mnote */

    /* The remainder of the fuzz input becomes the free-form entry payload that
     * follows the Pentax MakerNote header, so mutations drive the per-entry
     * offset/size parsing the loader performs. */
    const uint8_t *payload = data + 6;
    size_t payload_len = size - 6;
    if (payload_len > 4096) payload_len = 4096; /* keep per-input work small */

    /* Build the MakerNote blob:
     *   [marker 4 bytes "AOC\0"/"QVC\0"] [order 2 bytes] [count 2] [payload...]
     * plus mnote_off bytes of leading padding so the loader's
     * datao = 6 + n->offset path and the +4+2 adjustment are exercised with
     * fuzz-controlled displacement. */
    const unsigned char *marker;
    if ((ctrl0 & 1) == 0)       marker = (const unsigned char *)"AOC";
    else                        marker = (const unsigned char *)"QVC";

    size_t pad = (size_t)(mnote_off & 0x0f); /* small leading pad */
    size_t mnote_hdr = pad + 4 /*marker+NUL*/ + 2 /*order*/ + 2 /*count*/;
    size_t mnote_len = mnote_hdr + payload_len;

    unsigned char *mnote = (unsigned char *)malloc(mnote_len ? mnote_len : 1);
    if (!mnote) return 0;
    memset(mnote, 0, mnote_len);
    size_t mp = 0;
    for (size_t i = 0; i < pad; ++i) mnote[mp++] = (unsigned char)(0x90 + i);
    mnote[mp++] = marker[0];
    mnote[mp++] = marker[1];
    mnote[mp++] = marker[2];
    mnote[mp++] = 0x00;             /* "AOC\0"/"QVC\0" */
    mnote[mp++] = order_a;          /* 'I'/'M' selects intel/motorola, else v2 */
    mnote[mp++] = order_b;
    put16le(mnote + mp, tcount);    /* fuzzer owns the tag count */
    mp += 2;
    if (payload_len) memcpy(mnote + mp, payload, payload_len);
    mp += payload_len;

    /*
     * Build the Exif / TIFF container (little-endian) around the MakerNote:
     *
     *   "Exif\0\0"            (6 bytes app1 header)
     *   TIFF header "II" 0x2a, IFD0 offset = 8
     *   IFD0: 1 entry
     *     tag 0x927C (MakerNote), format 7 (UNDEFINED), count = mnote_len,
     *     value offset -> points at the MakerNote blob
     *   next-IFD offset = 0
     *   MakerNote blob
     */
    const char *EXIFHDR = "Exif\0\0";
    size_t exif_hdr_len = 6;
    size_t tiff_hdr = 8;           /* II 2a 00  + 4-byte IFD0 offset */
    size_t ifd0_off = 8;           /* relative to start of TIFF */
    size_t ifd0_count = 1;
    size_t ifd0_size = 2 + ifd0_count * 12 + 4; /* count field + entries + next */
    size_t mnote_tiff_off = tiff_hdr + ifd0_size; /* where blob goes (TIFF-rel) */

    size_t tiff_total = mnote_tiff_off + mnote_len;
    size_t total = exif_hdr_len + tiff_total;

    unsigned char *img = (unsigned char *)malloc(total);
    if (!img) { free(mnote); return 0; }
    memset(img, 0, total);

    size_t w = 0;
    memcpy(img + w, EXIFHDR, 6); w += 6;   /* app1 header "Exif\0\0" */
    size_t tiff_base = w;                   /* start of TIFF */

    img[w++] = 'I'; img[w++] = 'I';        /* intel byte order */
    put16le(img + w, 0x002a); w += 2;      /* magic */
    put32le(img + w, (uint32_t)ifd0_off); w += 4; /* IFD0 offset */

    /* IFD0 */
    size_t ifd0_abs = tiff_base + ifd0_off;
    size_t e = ifd0_abs;
    put16le(img + e, (uint16_t)ifd0_count); e += 2;
    /* entry 0: MakerNote */
    put16le(img + e, 0x927C);              e += 2; /* tag */
    put16le(img + e, 7);                   e += 2; /* format UNDEFINED */
    put32le(img + e, (uint32_t)mnote_len); e += 4; /* components / byte count */
    put32le(img + e, (uint32_t)mnote_tiff_off); e += 4; /* value offset (TIFF-rel) */
    /* next-IFD offset = 0 */
    put32le(img + e, 0); e += 4;

    /* MakerNote blob */
    memcpy(img + tiff_base + mnote_tiff_off, mnote, mnote_len);
    free(mnote);

    /*
     * Route 1 (NEW): feed through the loader entry point, which internally
     * calls exif_data_load_data -> interpret_maker_note -> Pentax loader.
     * This exercises exif_loader_get_data, a public entry no accepted
     * harness drives into this region.
     */
    ExifLoader *loader = exif_loader_new();
    if (loader) {
        exif_loader_write(loader, img, (unsigned int)total);
        ExifData *ld = exif_loader_get_data(loader);
        if (ld) {
            ExifMnoteData *mn = exif_data_get_mnote_data(ld);
            if (mn) {
                /* Drive the parsed MakerNote state through additional APIs:
                 * ref/save round-trip and value extraction. */
                exif_mnote_data_ref(mn);
                int num = exif_mnote_data_count(mn);
                for (int i = 0; i < num; ++i) {
                    char vbuf[256];
                    exif_mnote_data_get_value(mn, i, vbuf, sizeof(vbuf));
                }
                unsigned char *sbuf = NULL;
                unsigned int ssz = 0;
                exif_mnote_data_save(mn, &sbuf, &ssz);
                free(sbuf);
                exif_mnote_data_unref(mn);
            }
            exif_data_unref(ld);
        }
        exif_loader_unref(loader);
    }

    /*
     * Route 2 (anchor): drive the same bytes through the direct API so the
     * recorded-PoC mapping is preserved and mutations keep reaching the
     * MakerNote loaders. The Pentax loader is reached via interpret_maker_note.
     */
    ExifData *image = exif_data_new_from_data(img, (unsigned int)total);
    if (image) {
        exif_data_get_mnote_data(image);
        ExifMnoteData *mn = exif_data_get_mnote_data(image);
        if (mn) {
            int num = exif_mnote_data_count(mn);
            for (int i = 0; i < num; ++i) {
                char vbuf[256];
                exif_mnote_data_get_value(mn, i, vbuf, sizeof(vbuf));
            }
        }
        exif_data_unref(image);
    }

    free(img);
    return 0;
}