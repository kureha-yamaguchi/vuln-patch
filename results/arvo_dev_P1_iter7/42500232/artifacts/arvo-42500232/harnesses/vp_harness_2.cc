#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <libexif/exif-data.h>
#include <libexif/exif-loader.h>

/* Exercise the MakerNote value-interpretation path, like the reference harness. */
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
        unsigned int osz = 0;
        exif_data_save_data(image, &buf, &osz);
        free(buf);
        exif_data_fix(image);
        exif_data_unref(image);
    }
}

/* little-endian writers */
static void w16(unsigned char *p, uint16_t v) { p[0] = v & 0xff; p[1] = (v >> 8) & 0xff; }
static void w32(unsigned char *p, uint32_t v) {
    p[0] = v & 0xff; p[1] = (v >> 8) & 0xff; p[2] = (v >> 16) & 0xff; p[3] = (v >> 24) & 0xff;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    /* ---- ANCHOR: keep the reference harness mapping exactly. ---- */
    run_once(reinterpret_cast<const unsigned char *>(data),
             static_cast<unsigned int>(size));

    /* ---- EXPLORE: synthesize a Canon-identified MakerNote container ----
     *
     * exif_mnote_data_canon_identify() accepts a MakerNote when the EXIF data
     * carries a Make entry equal to "Canon". So we build an IFD0 containing:
     *   - tag 0x010f (Make) = "Canon"
     *   - tag 0x927c (MakerNote, UNDEFINED) whose content is a Canon-style
     *     mini-IFD: [count][entries...]. The fuzzer owns the count word and the
     *     per-entry format/components, which drive exif_mnote_data_canon_load's
     *     unchecked offset/count reads.
     */
    if (size < 8) return 0;

    /* Carve controlling fields from the fuzz bytes. */
    uint16_t mn_count = (uint16_t)(data[0] | (data[1] << 8)); /* tag count word */
    /* Use remaining bytes as the raw Canon mini-IFD entry payload. */
    const uint8_t *payload = data + 2;
    size_t payload_len = size - 2;

    /* Cap payload so we stay small/fast but still allow overflow conditions. */
    if (payload_len > 400) payload_len = 400;

    /* MakerNote body: 2-byte count + payload bytes (entries). */
    size_t mn_body_len = 2 + payload_len;

    /* Build the container.
     *
     * Layout (Intel byte order):
     *   [0..5]   "Exif\0\0"
     *   [6..]    TIFF header: "II" 2a 00, IFD0 offset = 8
     *   IFD0 at tiff+8: num_entries(2) + entries(12 each) + next_ifd(4)
     *     entry 0: Make      (0x010f) ASCII, count=6, value offset -> "Canon\0"
     *     entry 1: MakerNote (0x927c) UNDEFINED, count=mn_body_len,
     *              value offset -> maker note body
     *   then the string data + maker note body
     */
    const unsigned int TIFF = 6;            /* offset of TIFF header from buf start */
    const unsigned int IFD0 = TIFF + 8;     /* IFD0 right after 8-byte TIFF header */
    const unsigned int n_entries = 2;
    const unsigned int ifd_size = 2 + n_entries * 12 + 4;
    const unsigned int make_off = IFD0 + ifd_size;     /* "Canon\0" */
    const char make_str[] = "Canon";
    const unsigned int make_len = sizeof(make_str);    /* includes NUL = 6 */
    const unsigned int mn_off = make_off + make_len;   /* maker note body */

    size_t total = mn_off + mn_body_len;
    if (total > 100000) return 0; /* guard */

    unsigned char *buf = (unsigned char *)calloc(1, total);
    if (!buf) return 0;

    /* Exif header */
    memcpy(buf, "Exif\0\0", 6);

    /* TIFF header, Intel */
    buf[TIFF + 0] = 'I'; buf[TIFF + 1] = 'I';
    w16(buf + TIFF + 2, 0x002a);
    w32(buf + TIFF + 4, 8);               /* IFD0 offset (relative to TIFF) */

    /* IFD0 */
    w16(buf + IFD0, (uint16_t)n_entries);

    /* entry 0: Make (ASCII=2), count=make_len, value at make_off (TIFF-relative) */
    {
        unsigned char *e = buf + IFD0 + 2 + 0 * 12;
        w16(e + 0, 0x010f);               /* tag Make */
        w16(e + 2, 2);                    /* format ASCII */
        w32(e + 4, make_len);            /* components */
        w32(e + 8, make_off - TIFF);     /* offset relative to TIFF start */
    }

    /* entry 1: MakerNote (UNDEFINED=7), count=mn_body_len */
    {
        unsigned char *e = buf + IFD0 + 2 + 1 * 12;
        w16(e + 0, 0x927c);               /* tag MakerNote */
        w16(e + 2, 7);                    /* format UNDEFINED */
        w32(e + 4, (uint32_t)mn_body_len);
        w32(e + 8, mn_off - TIFF);       /* offset relative to TIFF start */
    }

    /* next IFD offset = 0 */
    w32(buf + IFD0 + 2 + n_entries * 12, 0);

    /* Make string */
    memcpy(buf + make_off, make_str, make_len);

    /* MakerNote body: Canon-style mini-IFD.
     * exif_mnote_data_canon_load reads the tag count at (6 + n->offset) where
     * n->offset is the maker-note tag's offset within the Exif payload.
     * Here the body begins with the (fuzzer-owned) count word, then entries.
     */
    w16(buf + mn_off, mn_count);
    if (payload_len) memcpy(buf + mn_off + 2, payload, payload_len);

    /* Feed the synthesized container through the public API. */
    run_once(buf, (unsigned int)total);

    free(buf);
    return 0;
}