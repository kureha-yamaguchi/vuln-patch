#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <libexif/exif-data.h>
#include <libexif/exif-loader.h>

/* Walk the parsed data the same way the reference harness does, so that
 * on the fixed build the whole exploration runs. */
static void dump_value(ExifEntry *entry, void *user_data) {
    char buf[256];
    exif_entry_get_value(entry, buf, sizeof(buf));
}
static void data_func(ExifContent *content, void *user_data) {
    exif_content_foreach_entry(content, dump_value, NULL);
}
static void exercise(ExifData *image) {
    if (!image) return;
    exif_data_get_mnote_data(image);
    exif_data_foreach_content(image, data_func, NULL);
    ExifMnoteData *mn = exif_data_get_mnote_data(image);
    if (mn) {
        int num = exif_mnote_data_count(mn);
        for (int i = 0; i < num; ++i) {
            char buf[256];
            exif_mnote_data_get_value(mn, i, buf, sizeof(buf));
        }
    }
    unsigned char *obuf = NULL;
    unsigned int osz = 0;
    exif_data_save_data(image, &obuf, &osz);
    free(obuf);
    exif_data_fix(image);
}

/* Helpers to write little-endian values. */
static void put16le(unsigned char *p, uint16_t v) {
    p[0] = v & 0xff; p[1] = (v >> 8) & 0xff;
}
static void put32le(unsigned char *p, uint32_t v) {
    p[0] = v & 0xff; p[1] = (v >> 8) & 0xff;
    p[2] = (v >> 16) & 0xff; p[3] = (v >> 24) & 0xff;
}

/*
 * Build a complete EXIF blob (II byte order) whose IFD0 contains a single
 * MakerNote (tag 0x927c) entry. The MakerNote payload is built to be
 * identified as a Pentax/Casio MakerNote ("AOC\0" or "QVC\0" or v1), so
 * interpret_maker_note dispatches to exif_mnote_data_pentax_new /
 * exif_mnote_data_pentax_load -- a dialect no accepted harness exercises.
 *
 * The attacker-controlled fields (variant selector, Pentax byte-order bytes,
 * tag-count short, entry words) are carved directly from the fuzz input and
 * handed to the library UNCLAMPED, so the fuzzer can violate the
 * offset-vs-buffer-size assumption inside exif_mnote_data_pentax_load.
 */
static ExifData *build_pentax(const uint8_t *data, size_t size) {
    /* Carve control bytes. */
    uint8_t variant_sel = size > 0 ? data[0] : 0;
    uint8_t order_byte0  = size > 1 ? data[1] : 'I';
    uint8_t order_byte1  = size > 2 ? data[2] : 'I';
    uint16_t tcount = size >= 5 ? (uint16_t)(data[3] | (data[4] << 8)) : 0;

    /* The rest of the fuzz input becomes the MakerNote tag payload body,
     * spliced after the Pentax header so entry words are attacker-owned. */
    const uint8_t *body = (size > 5) ? data + 5 : NULL;
    size_t body_len = (size > 5) ? size - 5 : 0;
    if (body_len > 4096) body_len = 4096; /* keep per-input work small */

    /* Compose the MakerNote payload. */
    /* Header part depends on the selected variant. */
    unsigned char hdr[8];
    size_t hdr_len = 0;
    switch (variant_sel % 3) {
        case 0: /* AOC\0 -> Pentax v2/v3 */
            hdr[0]='A'; hdr[1]='O'; hdr[2]='C'; hdr[3]='\0';
            hdr[4]=order_byte0; hdr[5]=order_byte1;
            hdr_len = 6;
            break;
        case 1: /* QVC\0 -> Casio v2 */
            hdr[0]='Q'; hdr[1]='V'; hdr[2]='C'; hdr[3]='\0';
            hdr[4]=order_byte0; hdr[5]=order_byte1;
            hdr_len = 6;
            break;
        default: /* neither -> Pentax v1 */
            hdr[0]=0x00; hdr[1]=0x1b;
            hdr_len = 2;
            break;
    }

    /* MakerNote payload = header + tag-count short + fuzz body. */
    size_t mn_len = hdr_len + 2 + body_len;
    unsigned char *mn = (unsigned char *)malloc(mn_len);
    if (!mn) return NULL;
    memcpy(mn, hdr, hdr_len);
    /* tag-count short is attacker-controlled (unclamped). */
    put16le(mn + hdr_len, tcount);
    if (body_len) memcpy(mn + hdr_len + 2, body, body_len);

    /*
     * TIFF/EXIF container:
     *   "Exif\0\0" (6)  + TIFF header (8) + IFD0.
     * IFD0 has 1 entry: MakerNote (tag 0x927c, type UNDEFINED=7),
     * count = mn_len, data offset -> where we place the MakerNote payload.
     *
     * The library derives offset_mnote from this entry's TIFF offset and
     * forwards it to exif_mnote_data_set_offset -> n->offset, which the
     * Pentax loader trusts against buf_size.
     */
    const size_t EXIF_HDR = 6;          /* "Exif\0\0" */
    const size_t TIFF_OFF = EXIF_HDR;   /* TIFF data begins here */
    /* TIFF layout (offsets relative to TIFF_OFF):
     *   0: "II" 2a 00
     *   4: IFD0 offset = 8
     *   8: IFD0 entry count (2)
     *  10: entry0 (12 bytes)
     *  22: next-IFD offset (4) = 0
     *  26: MakerNote payload...
     */
    size_t tiff_ifd0 = 8;
    size_t tiff_entry = 10;
    size_t tiff_next = 22;
    size_t tiff_mn = 26;
    size_t tiff_size = tiff_mn + mn_len;
    size_t total = EXIF_HDR + tiff_size;

    unsigned char *blob = (unsigned char *)malloc(total);
    if (!blob) { free(mn); return NULL; }
    memset(blob, 0, total);

    memcpy(blob, "Exif\0\0", 6);
    unsigned char *t = blob + TIFF_OFF;
    t[0]='I'; t[1]='I';
    put16le(t + 2, 0x002a);
    put32le(t + 4, (uint32_t)tiff_ifd0);

    /* IFD0: 1 entry */
    put16le(t + tiff_ifd0, 1);

    /* entry0: MakerNote */
    unsigned char *e = t + tiff_entry;
    put16le(e + 0, 0x927c);                 /* EXIF_TAG_MAKER_NOTE */
    put16le(e + 2, 7);                       /* EXIF_FORMAT_UNDEFINED */
    put32le(e + 4, (uint32_t)mn_len);        /* components = length */
    put32le(e + 8, (uint32_t)tiff_mn);       /* data offset within TIFF */

    put32le(t + tiff_next, 0);               /* no IFD1 */

    memcpy(t + tiff_mn, mn, mn_len);
    free(mn);

    ExifData *ed = exif_data_new_from_data(blob, (unsigned int)total);
    free(blob);
    return ed;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    /* Route 1 (NEW): drive the fuzz bytes into the Pentax/Casio MakerNote
     * loader via a self-built container, violating the offset-vs-buf_size
     * trust in exif_mnote_data_pentax_load. */
    ExifData *pentax = build_pentax(data, size);
    exercise(pentax);
    if (pentax) exif_data_unref(pentax);

    /* Route 2 (ANCHOR): keep the reference harness's exact byte-to-API
     * mapping so the recorded PoC still reaches its original site on the
     * vulnerable build and the whole exploration runs on the fixed build. */
    ExifData *raw = exif_data_new_from_data(data, (unsigned int)size);
    if (raw) {
        exercise(raw);
        unsigned char *buf = NULL;
        unsigned int sz = 0;
        exif_data_save_data(raw, &buf, &sz);
        free(buf);
        exif_data_fix(raw);
        exif_data_unref(raw);
    }

    return 0;
}