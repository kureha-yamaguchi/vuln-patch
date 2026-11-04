#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <libexif/exif-data.h>
#include <libexif/exif-loader.h>

/* Extract all MakerNote tags (as reference harness does) */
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

static void run_once(const unsigned char *d, unsigned int sz) {
    ExifData *image = exif_data_new_from_data(d, sz);
    if (image) {
        exif_data_get_mnote_data(image);
        data_dump(image);
        mnote_dump(image);
        unsigned char *buf = NULL;
        unsigned int outsz = 0;
        exif_data_save_data(image, &buf, &outsz);
        free(buf);
        exif_data_fix(image);
        exif_data_unref(image);
    }
}

/* little-endian helpers */
static void put16(unsigned char *p, unsigned int v) {
    p[0] = (unsigned char)(v & 0xff);
    p[1] = (unsigned char)((v >> 8) & 0xff);
}
static void put32(unsigned char *p, unsigned int v) {
    p[0] = (unsigned char)(v & 0xff);
    p[1] = (unsigned char)((v >> 8) & 0xff);
    p[2] = (unsigned char)((v >> 16) & 0xff);
    p[3] = (unsigned char)((v >> 24) & 0xff);
}

/*
 * Build an EXIF blob whose IFD0 contains a MakerNote tag holding a
 * Canon-style maker note. exif_mnote_data_canon_identify matches when the
 * IFD0 contains a Make entry equal to "Canon" AND the maker note is reachable,
 * so we add a Make tag = "Canon" plus a MakerNote tag (UNDEFINED) whose data
 * the Canon loader will walk. The Canon loader trusts n->offset (= the
 * MakerNote entry's value offset within the TIFF) in datao = 6 + n->offset
 * and then walks entries at o += 12 using a file-controlled tag count c.
 *
 * We carve the controlling fields from the fuzz bytes: the maker-note tag
 * count, and the per-entry format/components/value-offset bytes, letting the
 * fuzzer drive datao / o / dsize out of bounds.
 */
static void build_and_run_canon(const uint8_t *data, size_t size) {
    if (size < 8) return;

    /* carve controlling fields */
    unsigned int mn_count = ((unsigned int)data[0] << 8) | data[1]; /* tag count */
    /* The rest of fuzz bytes become the maker-note body (entries area). */
    const uint8_t *body = data + 2;
    size_t body_len = size - 2;

    /* Cap maker note body to keep allocation bounded but still large enough
     * to carry entries; do not clamp the count value itself. */
    if (body_len > 4096) body_len = 4096;

    /* Maker note layout the Canon loader expects at (6 + n->offset):
     *   [2 bytes count][12*count entries ...]
     * We place a 2-byte count then splice fuzz bytes as entries. */
    unsigned char mn[4096 + 2];
    unsigned int mn_len = 0;
    put16(mn + 0, mn_count & 0xffff);
    mn_len = 2;
    if (body_len > sizeof(mn) - 2) body_len = sizeof(mn) - 2;
    memcpy(mn + 2, body, body_len);
    mn_len += (unsigned int)body_len;

    /*
     * Now assemble a minimal TIFF/EXIF structure:
     *
     *   "Exif\0\0"            (6 bytes, ExifHeader)
     *   TIFF header:
     *     "II" 0x2a00         (byte order + magic)
     *     IFD0 offset = 8
     *   IFD0:
     *     entry count = 2
     *     entry[0] = Make (0x010f), ASCII, count=6, value "Canon\0" inline(>4 -> offset)
     *     entry[1] = MakerNote (0x927c), UNDEFINED(7), count=mn_len, value offset
     *     next IFD offset = 0
     *   Make string data
     *   MakerNote data (mn)
     *
     * Offsets inside the TIFF are relative to the TIFF start (after the 6-byte
     * Exif header). The MakerNote value offset becomes offset_mnote, which the
     * Canon loader uses as n->offset.
     */

    const char make_str[] = "Canon";          /* 6 bytes incl NUL */
    const unsigned int make_len = 6;

    unsigned char out[6 /*Exif hdr*/ + 8 /*tiff hdr*/ +
                      2 + 12 * 2 + 4 /*IFD0*/ +
                      6 /*Make*/ + 4096 + 2 /*MN*/ + 64];
    unsigned int p = 0;

    /* Exif header */
    memcpy(out + p, "Exif\0\0", 6); p += 6;
    unsigned int tiff = p; /* TIFF start */

    /* TIFF header (intel) */
    out[p++] = 'I'; out[p++] = 'I';
    put16(out + p, 0x002a); p += 2;
    put32(out + p, 8); p += 4;   /* IFD0 at offset 8 from TIFF start */

    /* IFD0 */
    unsigned int ifd0 = p;
    (void)ifd0;
    put16(out + p, 2); p += 2; /* 2 entries */

    unsigned int make_entry = p;
    unsigned int mn_entry;

    /* placeholders; fill value offsets after we know data positions */
    /* entry[0]: Make */
    put16(out + p, 0x010f);        /* tag Make */
    put16(out + p + 2, 2);         /* format ASCII */
    put32(out + p + 4, make_len);  /* count */
    /* value offset filled later */ p += 12;

    /* entry[1]: MakerNote */
    mn_entry = p;
    put16(out + p, 0x927c);        /* tag MakerNote */
    put16(out + p + 2, 7);         /* format UNDEFINED */
    put32(out + p + 4, mn_len);    /* count */
    /* value offset filled later */ p += 12;

    put32(out + p, 0); p += 4;     /* next IFD = 0 */

    /* Make string data */
    unsigned int make_data = p;
    memcpy(out + p, make_str, make_len);
    p += make_len;
    /* align to even */
    if (p & 1) out[p++] = 0;

    /* MakerNote data */
    unsigned int mn_data = p;
    memcpy(out + p, mn, mn_len);
    p += mn_len;

    /* Fill value offsets (relative to TIFF start) */
    put32(out + make_entry + 8, make_data - tiff);
    put32(out + mn_entry + 8, mn_data - tiff);

    run_once(out, p);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    /* Anchor: feed the raw bytes exactly as the reference harness does so the
     * recorded PoC still flows through the same API path. */
    run_once(reinterpret_cast<const unsigned char *>(data),
             static_cast<unsigned int>(size));

    /* Explore: build a Canon-dialect container from the fuzz bytes to drive
     * exif_mnote_data_canon_load's offset/count trust (H2). */
    build_and_run_canon(data, size);

    return 0;
}