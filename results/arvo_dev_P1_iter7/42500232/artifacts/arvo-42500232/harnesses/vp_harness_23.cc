#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <libexif/exif-data.h>
#include <libexif/exif-loader.h>

/* Walk every MakerNote entry and ask for its value. For Canon this drives
 * mnote_canon_entry_get_value -> mnote_canon_entry_count_values, which reads
 * exif_get_short(entry->data) and computes MIN(entry->size - 2, val) without
 * verifying that entry->data actually holds >= 2 bytes (the SETTINGS/
 * COLOR_INFORMATION path). */
static void mnote_value_sweep(ExifData *data) {
    ExifMnoteData *mn = exif_data_get_mnote_data(data);
    if (!mn) return;
    int num = exif_mnote_data_count(mn);
    for (int i = 0; i < num; ++i) {
        char buf[1024];
        /* identity / name / title / description exercise count-values paths */
        exif_mnote_data_get_name(mn, i);
        exif_mnote_data_get_title(mn, i);
        exif_mnote_data_get_description(mn, i);
        exif_mnote_data_get_value(mn, i, buf, sizeof(buf));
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
static void w16(unsigned char *p, uint16_t v) { p[0] = v & 0xff; p[1] = (v >> 8) & 0xff; }
static void w32(unsigned char *p, uint32_t v) {
    p[0] = v & 0xff; p[1] = (v >> 8) & 0xff; p[2] = (v >> 16) & 0xff; p[3] = (v >> 24) & 0xff;
}

/* Build a minimal EXIF+TIFF image whose IFD0 contains a MakerNote tag holding a
 * Canon MakerNote body. The Canon MakerNote is a plain little-endian IFD (no
 * header) that identify() accepts. We splice fuzzer-controlled bytes into the
 * Canon entry count, the per-entry tag/format/components fields and the value
 * area so that the count-values path sees attacker-chosen entry->data / size. */
static ExifData *build_canon(const uint8_t *data, size_t size) {
    /* Carve controlling fields from the fuzz bytes. */
    uint16_t canon_count = 1;
    uint16_t canon_tag   = 0x0001; /* MNOTE_CANON_TAG_SETTINGS_1 */
    uint16_t canon_fmt   = 3;      /* EXIF_FORMAT_SHORT */
    uint32_t canon_comp  = 1;      /* components */
    uint16_t val0        = 0;      /* value payload short */

    if (size >= 2)  canon_count = (uint16_t)(data[0] | (data[1] << 8));
    if (size >= 4)  canon_tag   = (uint16_t)(data[2] | (data[3] << 8));
    if (size >= 6)  canon_fmt   = (uint16_t)(data[4] | (data[5] << 8));
    if (size >= 10) canon_comp  = (uint32_t)(data[6] | (data[7] << 8) |
                                             (data[8] << 16) | (data[9] << 24));
    if (size >= 12) val0        = (uint16_t)(data[10] | (data[11] << 8));

    /* Keep the Canon entry count small enough to actually assemble a buffer, but
     * let the components field be fully attacker-controlled so size/data can go
     * degenerate. Cap count for buffer construction only. */
    uint16_t build_count = canon_count & 0x7; /* 0..7 entries built */

    /* ---- Build Canon MakerNote body (a bare IFD) ---- */
    /* layout: [count:2][entries: build_count*12][valuespace] */
    unsigned int n_entries = build_count ? build_count : 1;
    unsigned int mn_hdr = 2;
    unsigned int mn_entries = n_entries * 12;
    unsigned int mn_values = 64; /* small value pool */
    unsigned int mn_size = mn_hdr + mn_entries + mn_values;
    unsigned char *mn = (unsigned char *)calloc(1, mn_size);
    if (!mn) return NULL;

    w16(mn, (uint16_t)n_entries);
    for (unsigned int i = 0; i < n_entries; ++i) {
        unsigned char *e = mn + mn_hdr + i * 12;
        /* First entry uses the fuzzed tag/format/components; the rest are
         * plausible Canon SETTINGS entries so identify() is happy. */
        uint16_t tag = (i == 0) ? canon_tag : 0x0001;
        uint16_t fmt = (i == 0) ? canon_fmt : 3;
        uint32_t comp = (i == 0) ? canon_comp : 1;
        w16(e + 0, tag);
        w16(e + 2, fmt);
        w32(e + 4, comp);
        /* value: if small, inline; otherwise an offset into the value pool.
         * We point the offset at the start of the value pool, and write the
         * fuzzed short there so entry->data[0..1] is defined when size allows. */
        unsigned int valoff = mn_hdr + mn_entries; /* start of pool */
        w32(e + 8, valoff);
        /* also store inline short in case format*comp fits in 4 bytes */
        w16(e + 8, val0);
    }
    /* seed the value pool */
    w16(mn + mn_hdr + mn_entries, val0);

    /* ---- Build TIFF/EXIF wrapper ---- */
    /* "Exif\0\0" header (6) + TIFF: "II" 0x2a offset=8, one IFD0 with one tag:
     * EXIF_TAG_MAKER_NOTE (0x927c), format UNDEFINED(7), components=mn_size,
     * value offset -> maker note body. */
    const char exifhdr[6] = {'E','x','i','f',0,0};
    unsigned int tiff_hdr = 8;        /* II 2a 00 + offset(8) */
    unsigned int ifd0_off = 8;
    unsigned int ifd0_count = 1;
    unsigned int ifd0 = 2 + ifd0_count * 12 + 4; /* count + entries + next */
    unsigned int mnote_off_in_tiff = tiff_hdr + ifd0; /* where mn body goes */

    unsigned int tiff_size = mnote_off_in_tiff + mn_size;
    unsigned int total = 6 + tiff_size;
    unsigned char *buf = (unsigned char *)calloc(1, total);
    if (!buf) { free(mn); return NULL; }

    memcpy(buf, exifhdr, 6);
    unsigned char *tiff = buf + 6;

    tiff[0] = 'I'; tiff[1] = 'I';
    w16(tiff + 2, 0x002a);
    w32(tiff + 4, ifd0_off);

    unsigned char *pifd = tiff + ifd0_off;
    w16(pifd, (uint16_t)ifd0_count);
    unsigned char *entry = pifd + 2;
    w16(entry + 0, 0x927c);          /* EXIF_TAG_MAKER_NOTE */
    w16(entry + 2, 7);               /* UNDEFINED */
    w32(entry + 4, mn_size);         /* components = byte count */
    w32(entry + 8, mnote_off_in_tiff); /* offset into TIFF */
    w32(pifd + 2 + ifd0_count * 12, 0); /* next IFD = 0 */

    memcpy(tiff + mnote_off_in_tiff, mn, mn_size);
    free(mn);

    ExifData *ed = exif_data_new_from_data(buf, total);
    free(buf);
    return ed;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    /* ---- ANCHOR: keep the reference harness byte-to-API mapping exactly, so
     * the recorded Apple-MakerNote PoC still reaches exif_get_sshort. ---- */
    ExifData *image = exif_data_new_from_data(data, size);
    if (image) {
        exif_data_get_mnote_data(image);
        data_dump(image);
        mnote_value_sweep(image);
        unsigned char *sbuf = NULL;
        unsigned int ssz = 0;
        exif_data_save_data(image, &sbuf, &ssz);
        free(sbuf);
        exif_data_fix(image);
        exif_data_unref(image);
    }

    /* ---- EXPLORE: drive the SAME fuzz bytes into a Canon MakerNote container
     * and exercise the Canon value-interpretation path
     * (mnote_canon_entry_count_values / mnote_canon_entry_get_value), a
     * parallel caller of exif_get_short(entry->data) that trusts entry->size
     * and entry->data length. ---- */
    ExifData *canon = build_canon(data, size);
    if (canon) {
        /* confirm Canon was identified, then walk the value path */
        exif_data_get_mnote_data(canon);
        mnote_value_sweep(canon);
        data_dump(canon);
        exif_data_unref(canon);
    }

    return 0;
}