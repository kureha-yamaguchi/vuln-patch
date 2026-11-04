#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <libexif/exif-data.h>
#include <libexif/exif-loader.h>

/* Extract all MakerNote tags (same as reference harness). */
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

/*
 * H3 route: build a Fuji-identified MakerNote container in the harness,
 * then feed it (and the raw PoC/mutations) to exif_data_new_from_data,
 * which is exactly the reference harness's byte-to-API mapping.
 *
 * The Fuji loader starts at datao = 6 + n->offset and then does
 *   datao += exif_get_long(buf + datao + 8, INTEL)
 * before reading exif_get_short(buf + datao). The fuzzer owns that long
 * offset, the tag count and the entry bytes, which is what drives the
 * unvalidated per-entry regions in exif_mnote_data_fuji_load.
 */

/* Little-endian helpers. */
static void put16(unsigned char *p, unsigned v) {
    p[0] = (unsigned char)(v & 0xff);
    p[1] = (unsigned char)((v >> 8) & 0xff);
}
static void put32(unsigned char *p, unsigned v) {
    p[0] = (unsigned char)(v & 0xff);
    p[1] = (unsigned char)((v >> 8) & 0xff);
    p[2] = (unsigned char)((v >> 16) & 0xff);
    p[3] = (unsigned char)((v >> 24) & 0xff);
}

/*
 * Build an Exif blob:
 *   "Exif\0\0" + TIFF header (II*) + IFD0 with
 *     - tag 0x010F (Make) = "FUJIFILM"
 *     - tag 0x927C (MakerNote) pointing at a MakerNote block that starts
 *       with "FUJIFILM" so exif_mnote_data_fuji_identify fires.
 * The MakerNote body's long-offset field, tag count and entry fields are
 * spliced from the fuzz bytes so the fuzzer controls the unchecked
 * ranges in exif_mnote_data_fuji_load.
 */
static unsigned char *build_fuji_blob(const uint8_t *data, size_t size,
                                      unsigned int *out_len) {
    /* Carve control fields from the fuzz input. */
    unsigned mn_longoff = 0;   /* buf+datao+8 long -> extra datao advance */
    unsigned mn_tcount  = 0;   /* tag count at datao                      */
    const uint8_t *entry_src = data;
    size_t entry_len = size;
    if (size >= 2) { mn_tcount = data[0] | (data[1] << 8); }
    if (size >= 6) { mn_longoff = data[2] | (data[3] << 8) |
                                  (data[4] << 16) | (data[5] << 24);
                     entry_src = data + 6; entry_len = size - 6; }

    /* Cap entry payload so we build fast and stay small. */
    if (entry_len > 4096) entry_len = 4096;

    const char exif_hdr[6] = { 'E', 'x', 'i', 'f', 0, 0 };

    /* Layout inside the TIFF block (offsets relative to TIFF start = d+6).
     *   0  : "II*\0" + IFD0 offset (8)
     *   8  : IFD0: count(2) + 2 entries(12 each) + next(4)
     *   next big chunk: Make string, MakerNote body
     */
    const unsigned tiff_ifd0 = 8;
    const unsigned ifd0_entries = 2;
    const unsigned ifd0_size = 2 + ifd0_entries * 12 + 4;

    /* "FUJIFILM\0" for Make (9 bytes, pad to 10). */
    const char make_str[10] = { 'F','U','J','I','F','I','L','M',0,0 };
    unsigned make_off = tiff_ifd0 + ifd0_size;           /* in TIFF coords */
    unsigned make_len = 10;

    /* MakerNote body. It begins with "FUJIFILM" (8 bytes), then a 4-byte
     * IFD-offset field. The Fuji loader reads the long at datao+8; datao =
     * 6 + n->offset where n->offset is the MakerNote's offset within the
     * TIFF block (data->priv->offset_mnote). We place the MakerNote right
     * after the Make string. */
    unsigned mn_off = make_off + make_len;               /* in TIFF coords */

    /* Build the MakerNote body: "FUJIFILM" + longoff(4) + fuzz entry bytes. */
    unsigned mn_header = 12; /* 8 magic + 4 offset field */
    unsigned mn_body_len = mn_header + (unsigned)entry_len;
    /* Ensure a minimum so the identify heuristic and loader have room. */
    if (mn_body_len < mn_header + 32) mn_body_len = mn_header + 32;

    unsigned tiff_total = mn_off + mn_body_len;
    unsigned total = 6 + tiff_total;

    unsigned char *blob = (unsigned char *)calloc(1, total);
    if (!blob) return NULL;

    memcpy(blob, exif_hdr, 6);
    unsigned char *t = blob + 6; /* TIFF base */

    /* TIFF header. */
    t[0] = 'I'; t[1] = 'I';
    put16(t + 2, 0x002a);
    put32(t + 4, tiff_ifd0);

    /* IFD0. */
    unsigned char *ifd = t + tiff_ifd0;
    put16(ifd, ifd0_entries);

    /* Entry 0: Make (0x010F), ASCII (format 2), count = make_len, value ptr. */
    unsigned char *e0 = ifd + 2;
    put16(e0 + 0, 0x010F);
    put16(e0 + 2, 2);            /* ASCII */
    put32(e0 + 4, make_len);
    put32(e0 + 8, make_off);

    /* Entry 1: MakerNote (0x927C), UNDEFINED (format 7), count, value ptr. */
    unsigned char *e1 = ifd + 2 + 12;
    put16(e1 + 0, 0x927C);
    put16(e1 + 2, 7);           /* UNDEFINED */
    put32(e1 + 4, mn_body_len);
    put32(e1 + 8, mn_off);

    /* next IFD offset = 0 */
    put32(ifd + 2 + ifd0_entries * 12, 0);

    /* Make string. */
    memcpy(t + make_off, make_str, make_len);

    /* MakerNote body. */
    unsigned char *mn = t + mn_off;
    memcpy(mn, "FUJIFILM", 8);
    /* The 4-byte long offset the Fuji loader adds to datao. Fuzzer owns it. */
    put32(mn + 8, mn_longoff);
    /* Splice fuzz-controlled tag count where a sane body would store it:
     * the loader reads the count at buf+datao (after the +longoff advance),
     * so also drop the controlled count near the body start to influence
     * the typical no-advance case. */
    if (mn_body_len >= 14) put16(mn + 12, mn_tcount);
    /* Rest of body is the raw fuzz entry bytes. */
    if (entry_len) {
        unsigned avail = mn_body_len - mn_header;
        unsigned cp = (entry_len < avail) ? (unsigned)entry_len : avail;
        memcpy(mn + mn_header, entry_src, cp);
    }

    *out_len = total;
    return blob;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    /* --- Exploration route (H3): synthesize a Fuji MakerNote container and
     * drive it through the public exif_data_new_from_data path so that the
     * Fuji loader sees fuzzer-controlled offset/count/entry fields. This runs
     * BEFORE the anchored call so that on the fixed build the whole route is
     * exercised. --- */
    unsigned int blob_len = 0;
    unsigned char *blob = build_fuji_blob(data, size, &blob_len);
    if (blob) {
        ExifData *fimg = exif_data_new_from_data(blob, blob_len);
        if (fimg) {
            exif_data_get_mnote_data(fimg);
            data_dump(fimg);
            mnote_dump(fimg);
            exif_data_fix(fimg);
            exif_data_unref(fimg);
        }
        free(blob);
    }

    /* --- Anchor: identical byte-to-API mapping as the reference harness, so
     * the recorded PoC still reaches the known crash site on the vulnerable
     * build. --- */
    ExifData *image = exif_data_new_from_data(data, size);
    if (image) {
        exif_data_get_mnote_data(image);
        data_dump(image);
        mnote_dump(image);
        unsigned char *buf = NULL;
        unsigned int sz = 0;
        exif_data_save_data(image, &buf, &sz);
        free(buf);
        exif_data_fix(image);
        exif_data_unref(image);
    }

    return 0;
}