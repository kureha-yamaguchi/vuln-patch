#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <libexif/exif-data.h>
#include <libexif/exif-loader.h>

/*
 * H2: drive exif_mnote_data_pentax_load via the public API
 * (exif_data_new_from_data -> exif_data_load_data -> interpret_maker_note ->
 *  exif_mnote_data_load -> exif_mnote_data_pentax_load).
 *
 * We build a valid Exif + TIFF + IFD0 container in the harness, place a single
 * IFD0 entry for the MakerNote tag (0x927c) whose data offset and value bytes
 * are carved from the fuzz input, and start the MakerNote data with an
 * "AOC\0"/"QVC\0"/other magic so exif_mnote_data_pentax_identify selects the
 * Pentax loader. The fuzzer owns the maker-note offset, the byte-order bytes,
 * the tag count short, and the per-entry words -- these feed datao/n->offset
 * and the per-entry reads that the Pentax loader trusts against buf_size.
 *
 * We do NOT clamp the controlling fields; libFuzzer is free to drive them past
 * the buffer bounds to probe the same offset-vs-buf_size assumption that the
 * Apple loader violates.
 */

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

/* little-endian helpers for building the container */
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

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    /* Need a few control bytes plus some payload. */
    if (size < 8) return 0;

    /* Carve controlling fields from the first bytes. */
    uint8_t variant_sel     = data[0];          /* which Pentax magic */
    uint8_t order_sel       = data[1];          /* II / MM version byte */
    uint16_t mnote_rel_off  = (uint16_t)(data[2] | (data[3] << 8)); /* extra offset shift */
    uint16_t tcount         = (uint16_t)(data[4] | (data[5] << 8)); /* tag count short */
    /* data[6], data[7] reserved as extra entropy for the entry words below */

    const uint8_t *payload = data + 6;
    size_t payload_len = size - 6;

    /*
     * Container layout (Intel byte order throughout the TIFF part):
     *
     *   [0..5]   "Exif\0\0"            EXIF header
     *   [6..7]   "II"                  byte order
     *   [8..9]   0x2a00                magic
     *   [10..13] IFD0 offset = 8       (relative to TIFF start at byte 6)
     *   IFD0 at byte 6+8 = 14:
     *     [14..15] entry count = 1
     *     entry (12 bytes):
     *        tag    = 0x927c (MakerNote)
     *        format = 7 (UNDEFINED)
     *        count  = N  (size of maker-note blob)
     *        value  = offset of maker-note blob (relative to TIFF start)
     *     [.. ]   next-IFD offset = 0
     *   MakerNote blob (the Pentax maker note).
     */

    const size_t tiff_start = 6;           /* "II" lives here */
    const size_t ifd0_off   = 8;           /* relative to tiff_start */
    const size_t ifd0_abs   = tiff_start + ifd0_off;  /* = 14 */

    /* IFD0: 2-byte count + 1*12-byte entry + 4-byte next-ifd offset = 18 bytes */
    const size_t ifd0_bytes = 2 + 12 + 4;
    const size_t mnote_abs  = ifd0_abs + ifd0_bytes;   /* maker-note starts here */

    /* Build the maker-note blob.
     * It must begin with a Pentax/Casio-identifiable magic so that
     * exif_mnote_data_pentax_identify selects pentax_new, and so the
     * loader walks the AOC/QVC/v1 branches.
     *
     * The loader reads at datao = 6 + n->offset (n->offset is the maker-note
     * entry's data offset relative to the TIFF base). We set the maker-note
     * entry value to mnote_abs - tiff_start so n->offset points at our blob,
     * then +/- the fuzzer-controlled mnote_rel_off so the fuzzer can shove
     * datao past buf_size to exercise the offset-vs-buf_size trust.
     */

    /* Decide the magic prefix. */
    const char *magic;
    switch (variant_sel % 3) {
        case 0: magic = "AOC"; break;   /* Pentax v2/v3 / Casio v2 branch */
        case 1: magic = "QVC"; break;   /* Casio v2 branch */
        default: magic = "\x00\x1b"; break; /* v1 branch (no AOC/QVC) */
    }
    size_t magic_len = (variant_sel % 3 == 2) ? 2 : 3;

    /*
     * Maker-note blob construction:
     *   [0..magic_len-1]  magic (+NUL for AOC/QVC via memset below)
     *   [4]               order byte 'I'/'M' (only meaningful for AOC)
     *   [5]               order byte 'I'/'M'
     *   [6..7]            tag count short
     *   remainder         per-entry words from fuzz payload
     *
     * The library's identify functions inspect the MakerNote entry's data,
     * so we lay a plausible structure then let payload bytes fill the rest.
     */
    unsigned char ob = (order_sel & 1) ? 'I' : 'M';

    /* Compose maker-note body: header region (8 bytes) + fuzz payload tail. */
    const size_t mnote_header = 8;
    size_t mnote_len = mnote_header + payload_len;
    if (mnote_len < 16) mnote_len = 16;   /* ensure minimum room */

    unsigned char *mnote = (unsigned char *)malloc(mnote_len);
    if (!mnote) return 0;
    memset(mnote, 0, mnote_len);

    /* magic */
    memcpy(mnote, magic, magic_len);
    /* 4th byte of AOC/QVC is NUL (already memset); order bytes at [4],[5] */
    mnote[4] = ob;
    mnote[5] = ob;
    /* tag count short at [6..7] (loader also re-derives from datao) */
    put16(mnote + 6, tcount);
    /* splice fuzz payload into the entry-word region */
    if (payload_len) {
        size_t copy = payload_len;
        if (mnote_header + copy > mnote_len) copy = mnote_len - mnote_header;
        memcpy(mnote + mnote_header, payload, copy);
    }

    /* Total container size. */
    size_t total = mnote_abs + mnote_len;
    unsigned char *buf = (unsigned char *)malloc(total);
    if (!buf) { free(mnote); return 0; }
    memset(buf, 0, total);

    /* EXIF header */
    memcpy(buf, "Exif\0\0", 6);
    /* TIFF header (Intel) */
    buf[tiff_start + 0] = 'I';
    buf[tiff_start + 1] = 'I';
    put16(buf + tiff_start + 2, 0x002a);
    put32(buf + tiff_start + 4, (uint32_t)ifd0_off);

    /* IFD0 */
    unsigned char *ifd0 = buf + ifd0_abs;
    put16(ifd0, 1);                                  /* 1 entry */
    unsigned char *entry = ifd0 + 2;
    put16(entry + 0, 0x927c);                        /* EXIF_TAG_MAKER_NOTE */
    put16(entry + 2, 7);                             /* UNDEFINED */
    put32(entry + 4, (uint32_t)mnote_len);           /* components = blob size */

    /* The maker-note data offset (relative to TIFF start at buf+6).
       Base points at our blob; the fuzzer shifts it via mnote_rel_off so that
       6 + n->offset can wander out of bounds. */
    uint32_t base_off = (uint32_t)(mnote_abs - tiff_start);
    uint32_t data_off = base_off + mnote_rel_off;    /* intentionally unclamped */
    put32(entry + 8, data_off);

    /* next IFD offset = 0 */
    put32(ifd0 + 2 + 12, 0);

    /* maker-note blob */
    memcpy(buf + mnote_abs, mnote, mnote_len);
    free(mnote);

    /* Drive the real public API with our crafted container. */
    ExifData *image = exif_data_new_from_data(buf, (unsigned int)total);
    if (image) {
        exif_data_get_mnote_data(image);
        data_dump(image);
        mnote_dump(image);
        unsigned char *sbuf = NULL;
        unsigned int ssz = 0;
        exif_data_save_data(image, &sbuf, &ssz);
        free(sbuf);
        exif_data_fix(image);
        exif_data_unref(image);
    }

    free(buf);
    return 0;
}