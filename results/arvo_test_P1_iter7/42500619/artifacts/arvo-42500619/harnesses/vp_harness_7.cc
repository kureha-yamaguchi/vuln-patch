#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <libexif/exif-data.h>
#include <libexif/exif-loader.h>

/* Extract all MakerNote tags, as the reference harness does */
static void mnote_dump(ExifData *data) {
    ExifMnoteData *mn = exif_data_get_mnote_data(data);
    if (mn) {
        int num = exif_mnote_data_count(mn);
        for (int i = 0; i < num; ++i) {
            char buf[1024];
            exif_mnote_data_get_value(mn, i, buf, sizeof(buf));
        }
    }
}

static void dump_value(ExifEntry *entry, void *user_data) {
    char buf[1024];
    exif_entry_get_value(entry, buf, sizeof(buf));
}
static void data_func(ExifContent *content, void *user_data) {
    exif_content_foreach_entry(content, dump_value, NULL);
}
static void data_dump(ExifData *data) {
    exif_data_foreach_content(data, data_func, NULL);
}

/* little-endian writers */
static void put16(unsigned char *p, uint16_t v) {
    p[0] = (unsigned char)(v & 0xff);
    p[1] = (unsigned char)((v >> 8) & 0xff);
}
static void put32(unsigned char *p, uint32_t v) {
    p[0] = (unsigned char)(v & 0xff);
    p[1] = (unsigned char)((v >> 8) & 0xff);
    p[2] = (unsigned char)((v >> 16) & 0xff);
    p[3] = (unsigned char)((v >> 24) & 0xff);
}

/*
 * Build an EXIF/TIFF container with Make='Canon' in IFD0 plus a MakerNote
 * entry in the Exif sub-IFD. The MakerNote's data-offset (which becomes the
 * loader's n->offset) and the tag-count short and per-entry records are
 * driven from the fuzz bytes, so the Canon loader sees an offset that may be
 * inconsistent with buf_size (the H4 root-cause assumption).
 */
static unsigned char *build_canon(const uint8_t *data, size_t size,
                                  unsigned int *out_len) {
    /* Carve controlling fields from the front of the input. */
    uint16_t mn_off_raw = 0;
    uint16_t mn_len_raw = 0;
    if (size >= 2) mn_off_raw = (uint16_t)(data[0] | (data[1] << 8));
    if (size >= 4) mn_len_raw = (uint16_t)(data[2] | (data[3] << 8));

    const uint8_t *payload = (size > 4) ? data + 4 : data;
    size_t paylen = (size > 4) ? size - 4 : 0;

    /* Keep the MakerNote blob small/bounded but fully fuzzer-controlled. */
    unsigned int mn_data_len = (unsigned int)(paylen & 0x3ff); /* up to 1023 */
    if (mn_data_len < 32) mn_data_len = 32;

    /* Layout (TIFF stream begins after 6-byte EXIF header):
     *   [0..1]  byte order "II"
     *   [2..3]  0x002a
     *   [4..7]  IFD0 offset (8)
     *   IFD0 @8:
     *     count=2
     *     entry Make  (ASCII)  -> points to "Canon\0"
     *     entry ExifIFD (LONG) -> points to Exif sub-IFD
     *     next-ifd = 0
     *   ExifIFD:
     *     count=1
     *     entry MakerNote (UNDEFINED) -> points to maker-note blob
     *     next-ifd = 0
     *   "Canon\0" string
     *   maker-note blob (fuzzer-owned)
     */

    const char make_str[] = "Canon\0"; /* 6 incl. NUL + pad */
    unsigned int make_len = 6;

    /* Offsets within TIFF stream */
    unsigned int tiff_hdr = 8;
    unsigned int ifd0_off = 8;
    unsigned int ifd0_size = 2 + 2 * 12 + 4; /* 30 */
    unsigned int exififd_off = ifd0_off + ifd0_size;
    unsigned int exififd_size = 2 + 1 * 12 + 4; /* 18 */
    unsigned int make_off = exififd_off + exififd_size;
    unsigned int mnote_off = make_off + make_len;

    unsigned int tiff_size = mnote_off + mn_data_len;
    unsigned int total = 6 + tiff_size; /* EXIF header + TIFF */

    unsigned char *b = (unsigned char *)malloc(total);
    if (!b) { *out_len = 0; return NULL; }
    memset(b, 0, total);

    /* EXIF header */
    memcpy(b, "Exif\0\0", 6);
    unsigned char *t = b + 6; /* TIFF stream base */

    /* TIFF header */
    t[0] = 'I'; t[1] = 'I';
    put16(t + 2, 0x002a);
    put32(t + 4, tiff_hdr);

    /* IFD0 */
    unsigned char *p = t + ifd0_off;
    put16(p, 2); /* 2 entries */
    unsigned char *e = p + 2;

    /* Make: tag 0x010f, format ASCII (2), count=make_len */
    put16(e + 0, 0x010f);
    put16(e + 2, 2);
    put32(e + 4, make_len);
    put32(e + 8, make_off);
    e += 12;

    /* ExifIFD pointer: tag 0x8769, format LONG (4), count=1 */
    put16(e + 0, 0x8769);
    put16(e + 2, 4);
    put32(e + 4, 1);
    put32(e + 8, exififd_off);
    e += 12;

    put32(e, 0); /* next IFD = 0 */

    /* Exif sub-IFD */
    p = t + exififd_off;
    put16(p, 1);
    e = p + 2;

    /* MakerNote: tag 0x927c, format UNDEFINED (7), count=mn_data_len */
    put16(e + 0, 0x927c);
    put16(e + 2, 7);
    put32(e + 4, mn_data_len);
    /* data-offset field -> this becomes offset_mnote -> n->offset.
     * Point it at mnote_off but let the fuzzer perturb it with mn_off_raw. */
    {
        uint32_t mnote_data_off = mnote_off + (uint32_t)mn_off_raw;
        put32(e + 8, mnote_data_off);
    }
    e += 12;
    put32(e, 0);

    /* Make string */
    memcpy(t + make_off, make_str, make_len);

    /* MakerNote blob: tag-count short + fuzzer payload. The Canon loader
     * reads the first short as the tag count and loops over 12-byte records.
     * Splice fuzzer payload over the whole blob so count/records are owned. */
    {
        unsigned char *mn = t + mnote_off;
        /* First put the fuzzer-chosen tag count. */
        put16(mn, mn_len_raw);
        /* Then copy remaining payload after the count short. */
        unsigned int avail = mn_data_len > 2 ? mn_data_len - 2 : 0;
        unsigned int cp = (unsigned int)paylen;
        if (cp > avail) cp = avail;
        if (cp) memcpy(mn + 2, payload, cp);
    }

    *out_len = total;
    return b;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    static bool inited = false;
    if (!inited) inited = true;

    /* ---- Route 1 (ANCHOR): feed PoC bytes exactly as the reference harness.
     * This keeps the recorded Apple-MakerNote PoC a valid seed and reproduces
     * the anchored path on the vulnerable build. ---- */
    {
        ExifData *image = exif_data_new_from_data(data, size);
        if (image) {
            exif_data_get_mnote_data(image);
            data_dump(image);
            mnote_dump(image);
            exif_data_unref(image);
        }
    }

    /* ---- Route 2 (NEW, H4): drive the SAME fuzz bytes into a Canon-identified
     * MakerNote container, exercising exif_mnote_data_canon_load and
     * exif_mnote_data_canon_identify with a fuzzer-controlled n->offset and
     * tag-count that may violate the offset-vs-buffer assumption. ---- */
    {
        unsigned int blen = 0;
        unsigned char *blob = build_canon(data, size, &blen);
        if (blob && blen) {
            ExifData *cimg = exif_data_new_from_data(blob, blen);
            if (cimg) {
                /* Force the maker-note path and parsing to run fully. */
                exif_data_get_mnote_data(cimg);
                data_dump(cimg);
                mnote_dump(cimg);

                /* Also exercise the save path (different route through region). */
                unsigned char *sbuf = NULL;
                unsigned int ssz = 0;
                exif_data_save_data(cimg, &sbuf, &ssz);
                if (sbuf) free(sbuf);

                exif_data_fix(cimg);
                exif_data_unref(cimg);
            }
        }
        if (blob) free(blob);
    }

    return 0;
}