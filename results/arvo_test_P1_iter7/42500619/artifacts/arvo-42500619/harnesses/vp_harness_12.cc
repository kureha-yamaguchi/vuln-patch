#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <libexif/exif-data.h>
#include <libexif/exif-loader.h>

/* Exercise all entry points the same way the reference harness does. */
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

/* Run the full generic treatment over a parsed ExifData, like the reference. */
static void exercise(ExifData *image) {
    if (!image) return;
    exif_data_get_mnote_data(image);
    data_dump(image);
    mnote_dump(image);
    unsigned char *obuf = NULL;
    unsigned int osz = 0;
    exif_data_save_data(image, &obuf, &osz);
    free(obuf);
    exif_data_fix(image);
    exif_data_unref(image);
}

/* little-endian store helpers */
static void w16(unsigned char *p, uint16_t v) { p[0] = v & 0xff; p[1] = (v >> 8) & 0xff; }
static void w32(unsigned char *p, uint32_t v) {
    p[0] = v & 0xff; p[1] = (v >> 8) & 0xff; p[2] = (v >> 16) & 0xff; p[3] = (v >> 24) & 0xff;
}

/*
 * Build an Exif/TIFF (II) container whose IFD0 has a single MakerNote entry
 * (tag 0x927c) pointing at a payload that begins "FUJIFILM" followed by a
 * fuzzer-controlled 4-byte intra-note offset, tag count and entry bytes.
 *
 * The MakerNote entry's offset field (where in the TIFF the MakerNote data
 * lives) becomes data->priv->offset_mnote, which propagates to
 * exif_mnote_data_set_offset -> n->offset inside exif_mnote_data_fuji_load.
 * We let the fuzzer drive that offset, the embedded 4-byte offset, and the
 * tag count so the fuji loader sees an offset inconsistent with buf_size.
 */
static void build_and_run_fuji(const uint8_t *data, size_t size) {
    /* Carve controlling fields from the fuzz bytes. */
    uint32_t mnote_entry_offset = 0;  /* MakerNote tag's data offset (-> n->offset region) */
    uint32_t embedded_off       = 0;  /* 4-byte intra-note offset read by fuji_load */
    uint16_t tag_count          = 0;  /* tag count stored inside the fuji note */
    uint16_t mn_count_field     = 1;  /* IFD0 entry count */

    size_t pos = 0;
    if (size >= 4) { memcpy(&mnote_entry_offset, data + pos, 4); pos += 4; }
    if (size >= 8) { memcpy(&embedded_off, data + pos, 4); pos += 4; }
    if (size >= 10) { memcpy(&tag_count, data + pos, 2); pos += 2; }

    /* The remaining bytes become the MakerNote payload tail (entries area). */
    const uint8_t *tail = (pos <= size) ? data + pos : data;
    size_t tail_len = (pos <= size) ? size - pos : 0;
    if (tail_len > 4096) tail_len = 4096;

    /*
     * Layout of the buffer we hand to exif_data_new_from_data:
     *   [0..5]   "Exif\0\0"
     *   [6..]    TIFF: "II" 0x2a00  ifd0_offset(=8)
     *   IFD0 at TIFF-relative offset 8 (absolute 14):
     *     count (2) = 1
     *     entry[0] (12): tag=0x927c, fmt=UNDEFINED(7), comps=mnote_size,
     *                    value/offset = mnote_data_offset (TIFF-relative)
     *     next-ifd (4) = 0
     *   MakerNote payload = "FUJIFILM" + w32(embedded_off) + w16(tag_count) + tail
     */

    unsigned char mnote[8 + 4 + 2 + 4096];
    size_t mn = 0;
    memcpy(mnote + mn, "FUJIFILM", 8); mn += 8;
    w32(mnote + mn, embedded_off); mn += 4;
    w16(mnote + mn, tag_count); mn += 2;
    if (tail_len) { memcpy(mnote + mn, tail, tail_len); mn += tail_len; }
    size_t mnote_size = mn;

    /* TIFF body starts at absolute offset 6. */
    const size_t tiff_hdr = 8;         /* "II" 0x2a00 off(4) */
    const size_t ifd_off  = 8;         /* TIFF-relative IFD0 offset */
    const size_t ifd_bytes = 2 + 12 + 4;

    /* Place MakerNote data right after the IFD0 (TIFF-relative). */
    size_t mnote_tiff_off = ifd_off + ifd_bytes;  /* TIFF-relative */

    size_t total = 6 /*Exif*/ + tiff_hdr + (mnote_tiff_off - tiff_hdr) + ifd_bytes_unused:
        ; /* placeholder, computed below */

    /* Compute real total size: 6 + TIFF region.
       TIFF region = ifd_off (8) + ifd_bytes + mnote_size, but IFD sits at ifd_off. */
    size_t tiff_region = ifd_off + ifd_bytes + mnote_size;
    total = 6 + tiff_region;

    if (total > 0x20000) return;  /* keep it small and fast */

    unsigned char *buf = (unsigned char *)malloc(total);
    if (!buf) return;
    memset(buf, 0, total);

    /* Exif header */
    memcpy(buf, "Exif\0\0", 6);

    unsigned char *tiff = buf + 6;     /* TIFF-relative base */
    /* TIFF header */
    memcpy(tiff, "II", 2);
    w16(tiff + 2, 0x002a);
    w32(tiff + 4, (uint32_t)ifd_off);

    /* IFD0 */
    unsigned char *ifd = tiff + ifd_off;
    /* mn_count_field: let fuzzer-ish count but keep at least 1 entry valid */
    (void)mn_count_field;
    w16(ifd, 1);                       /* one entry */
    unsigned char *e = ifd + 2;
    w16(e + 0, 0x927c);                /* EXIF_TAG_MAKER_NOTE */
    w16(e + 2, 7);                     /* EXIF_FORMAT_UNDEFINED */
    w32(e + 4, (uint32_t)mnote_size);  /* components = byte count */
    /*
     * The value/offset field: this is the MakerNote data offset, which the
     * parser records as offset_mnote and forwards to the fuji loader as
     * n->offset. Use the fuzzer-controlled value directly so the loader sees
     * an offset potentially inconsistent with buf_size. Fall back to the
     * real location so at least the baseline case is well-formed.
     */
    uint32_t data_off = mnote_entry_offset;
    /* Mix: if fuzzer offset looks wild, still also try the valid location by
       keeping the real offset as the stored value when the fuzz value is 0. */
    if (data_off == 0) data_off = (uint32_t)mnote_tiff_off;
    w32(e + 8, data_off);

    /* next IFD offset = 0 */
    w32(e + 12, 0);

    /* MakerNote payload at its real TIFF-relative location */
    memcpy(tiff + mnote_tiff_off, mnote, mnote_size);

    /* Drive the Fuji route. */
    ExifData *image = exif_data_new_from_data(buf, (unsigned int)total);
    exercise(image);

    free(buf);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    /* ---- Anchor: feed PoC bytes verbatim, exactly like the reference harness.
       This preserves the seed's byte->API mapping and keeps the known Apple
       path reachable from the seed input. ---- */
    {
        ExifData *image = exif_data_new_from_data(data, (unsigned int)size);
        exercise(image);
    }

    /* ---- Explore: build a Fuji-identified MakerNote container from the same
       fuzz bytes and drive exif_mnote_data_fuji_load via the public API with
       an attacker-controlled n->offset / embedded offset / tag count. ---- */
    build_and_run_fuji(data, size);

    return 0;
}