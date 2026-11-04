#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <libexif/exif-data.h>
#include <libexif/exif-loader.h>

/* Walk and evaluate every MakerNote tag, forcing the loaders to materialize
 * entries so a subsequent save iterates over attacker-shaped data. */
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

/* Common driver: parse -> evaluate -> SAVE (the H8 route) -> fix. */
static void drive(const unsigned char *d, unsigned int ds) {
    ExifData *image = exif_data_new_from_data(d, ds);
    if (!image)
        return;

    /* Force loaders to produce entries. */
    exif_data_get_mnote_data(image);
    data_dump(image);
    mnote_dump(image);

    /* H8: load-then-save. exif_data_save_data iterates each MakerNote's
     * save method (e.g. exif_mnote_data_canon_save), which recomputes
     * s = exif_format_get_size(format) * components from the entries left
     * by load and trusts their sizes/offsets. */
    unsigned char *buf = NULL;
    unsigned int sz = 0;
    exif_data_save_data(image, &buf, &sz);
    if (buf)
        free(buf);

    exif_data_fix(image);

    /* Save a second time after fix to re-exercise the save path over the
     * (possibly re-normalized) entries. */
    buf = NULL;
    sz = 0;
    exif_data_save_data(image, &buf, &sz);
    if (buf)
        free(buf);

    exif_data_unref(image);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {

    /* ---- ANCHOR ----
     * Feed the raw PoC bytes to the API exactly as the reference harness
     * does, then additionally drive the save path. This keeps the recorded
     * PoC a valid crasher while adding the new load-then-save route. */
    drive(data, (unsigned int) size);

    /* ---- EXPLORE: synthesize a Canon-dialect MakerNote container ----
     * Build an Exif/TIFF scaffold whose IFD0 carries a MakerNote tag whose
     * data region begins with Canon-identifying bytes, so interpret_maker_note
     * selects the Canon loader and the subsequent save hits
     * exif_mnote_data_canon_save with attacker-shaped format/components.
     *
     * Field layout for the synthetic MakerNote entries is carved directly
     * from the fuzz bytes so libFuzzer owns format/components (unclamped). */
    if (size < 8)
        return 0;

    /* The Canon MakerNote body: a 2-byte entry count, then count*12-byte
     * entries, then a 4-byte next pointer. We let the fuzzer control the
     * entry bodies entirely (tag/format/components), which is what the save
     * path trusts. */
    unsigned int mn_count = data[0] & 0x07;          /* 0..7 entries */
    unsigned int mn_body = 2 + mn_count * 12 + 4;

    /* Assemble container. */
    /* TIFF header (II) is at offset 6 (after "Exif\0\0"). All IFD offsets
     * below are relative to that TIFF base. */
    unsigned int tiff_sz = 8                 /* TIFF header */
                         + 2 + 12 * 1 + 4    /* IFD0: 1 entry + next ptr */
                         + mn_body;          /* MakerNote data block */
    unsigned int total = 6 + tiff_sz;
    unsigned char *img = (unsigned char *) malloc(total);
    if (!img)
        return 0;
    memset(img, 0, total);

    /* "Exif\0\0" */
    memcpy(img, "Exif\0\0", 6);
    unsigned char *tiff = img + 6;

    /* TIFF header: II, 0x002a, IFD0 at offset 8 */
    tiff[0] = 'I'; tiff[1] = 'I';
    tiff[2] = 0x2a; tiff[3] = 0x00;
    tiff[4] = 0x08; tiff[5] = 0x00; tiff[6] = 0x00; tiff[7] = 0x00;

    /* IFD0 starts at tiff+8 */
    unsigned char *ifd0 = tiff + 8;
    ifd0[0] = 0x01; ifd0[1] = 0x00;          /* 1 entry */

    /* The MakerNote data block is placed after IFD0 structure.
     * IFD0 structure size = 2 + 12 + 4 = 18 bytes, so MakerNote data
     * begins at TIFF offset 8 + 18 = 26. */
    unsigned int mn_off = 8 + 2 + 12 + 4;    /* = 26 */

    /* Entry 0: MakerNote tag (0x927c), format UNDEFINED(7), count = mn_body,
     * value offset = mn_off (relative to TIFF base). */
    unsigned char *e = ifd0 + 2;
    e[0] = 0x7c; e[1] = 0x92;                 /* tag 0x927c (MakerNote) */
    e[2] = 0x07; e[3] = 0x00;                 /* format 7 (UNDEFINED) */
    e[4] = (unsigned char)(mn_body & 0xff);   /* components (LE long) */
    e[5] = (unsigned char)((mn_body >> 8) & 0xff);
    e[6] = 0x00; e[7] = 0x00;
    e[8] = (unsigned char)(mn_off & 0xff);    /* value offset (LE long) */
    e[9] = (unsigned char)((mn_off >> 8) & 0xff);
    e[10] = 0x00; e[11] = 0x00;

    /* IFD0 next-IFD pointer = 0 (no IFD1) */
    unsigned char *next = e + 12;
    next[0] = next[1] = next[2] = next[3] = 0;

    /* MakerNote data block. Canon's identify heuristic keys off the
     * containing IFD/model context; its loader reads from offset 6+n->offset.
     * We fill the body: count then entries, carving format/components from
     * the fuzz stream so the save recompute (exif_format_get_size*components)
     * sees fuzzer-chosen values. */
    unsigned char *mnb = tiff + mn_off;
    mnb[0] = (unsigned char)(mn_count & 0xff);
    mnb[1] = (unsigned char)((mn_count >> 8) & 0xff);

    unsigned int src = 1;  /* fuzz byte cursor (byte 0 used for count) */
    for (unsigned int i = 0; i < mn_count; ++i) {
        unsigned char *ent = mnb + 2 + i * 12;
        /* tag */
        ent[0] = (src < size) ? data[src++] : 0;
        ent[1] = (src < size) ? data[src++] : 0;
        /* format (controls exif_format_get_size) */
        ent[2] = (src < size) ? data[src++] : 0;
        ent[3] = (src < size) ? data[src++] : 0;
        /* components (LE long) -- unclamped, fuzzer owned */
        ent[4] = (src < size) ? data[src++] : 0;
        ent[5] = (src < size) ? data[src++] : 0;
        ent[6] = (src < size) ? data[src++] : 0;
        ent[7] = (src < size) ? data[src++] : 0;
        /* per-entry data offset (LE long) */
        ent[8] = (src < size) ? data[src++] : 0;
        ent[9] = (src < size) ? data[src++] : 0;
        ent[10] = (src < size) ? data[src++] : 0;
        ent[11] = (src < size) ? data[src++] : 0;
    }
    /* next pointer of MakerNote IFD = 0 */
    /* (already zeroed by memset) */

    /* Drive the synthetic Canon container through parse -> save. */
    drive(img, total);

    free(img);
    return 0;
}