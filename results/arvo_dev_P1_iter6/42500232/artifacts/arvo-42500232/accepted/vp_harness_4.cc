#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <libexif/exif-data.h>
#include <libexif/exif-loader.h>

/* Extract all MakerNote tags (like the reference harness). */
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

/* Little-endian helpers for building a synthetic container. */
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
 * Build an Exif blob whose MakerNote (tag 0x927C) is Fuji-identified:
 * the MakerNote data begins with "FUJIFILM" followed by a fuzzer-owned
 * 4-byte long offset. The IFD0 also carries a MAKE tag of "FUJIFILM"
 * to help identification. The fuzzer owns the long offset, the tag
 * count, and the entry bytes inside the MakerNote.
 *
 * Returns a malloc'd buffer (caller frees) and sets *out_len, or NULL.
 */
static unsigned char *build_fuji_blob(const uint8_t *data, size_t size,
                                      unsigned int *out_len) {
    /* We need at least a few controlling bytes. */
    if (size < 8) return NULL;

    /* Carve the controlling fields explicitly from the fuzz bytes.
       Give the fuzzer the whole range — no clamping to "safe" values. */
    unsigned int fuji_long_off =
        (unsigned)data[0] | ((unsigned)data[1] << 8) |
        ((unsigned)data[2] << 16) | ((unsigned)data[3] << 24);

    /* The payload that forms the body of the MakerNote after the
       "FUJIFILM" magic + 4-byte offset. The Fuji loader seeks to
       datao = 6 + n->offset, then datao += exif_get_long(buf+datao+8),
       then reads the tag count and entries from there. We splice the
       remaining fuzz bytes directly so count/entry bytes are owned. */
    const uint8_t *payload = data + 4;
    size_t payload_len = size - 4;

    /* Cap payload so the whole thing stays within a sane APP1 size. */
    if (payload_len > 50000) payload_len = 50000;

    /* MakerNote content: "FUJIFILM" (8) + 4-byte long offset + payload. */
    const char fuji_magic[8] = {'F','U','J','I','F','I','L','M'};
    size_t mnote_len = 8 + 4 + payload_len;

    /* MAKE string value. */
    const char make_str[] = "FUJIFILM";
    size_t make_len = sizeof(make_str); /* includes NUL */

    /*
     * Layout of the TIFF part (what follows the 6-byte Exif header):
     *   [0..1]   byte order "II"
     *   [2..3]   0x002a
     *   [4..7]   offset to IFD0 (=8)
     *   [8..9]   number of IFD0 entries (=2)
     *   entries (12 bytes each):
     *       tag 0x010F (Make)       -> offset into data area
     *       tag 0x927C (MakerNote)  -> offset into data area
     *   [after] next-IFD offset (=0)
     *   data area: MAKE string, then MakerNote content
     */
    size_t tiff_hdr = 8;
    size_t ifd_count = 2;
    size_t ifd_entries = ifd_count * 12;
    size_t next_ifd = 4;
    size_t ifd_total = 2 /*count*/ + ifd_entries + next_ifd;

    size_t data_area_off = tiff_hdr + ifd_total;
    size_t make_off = data_area_off;
    size_t mnote_off = make_off + make_len;

    size_t tiff_total = mnote_off + mnote_len;

    /* Full blob = 6-byte Exif header + TIFF part. */
    size_t total = 6 + tiff_total;
    if (total > 200000) return NULL;

    unsigned char *blob = (unsigned char *)malloc(total);
    if (!blob) return NULL;
    memset(blob, 0, total);

    /* Exif header: "Exif\0\0" */
    memcpy(blob, "Exif\0\0", 6);
    unsigned char *t = blob + 6; /* TIFF base */

    /* Byte order + magic + IFD0 offset */
    t[0] = 'I'; t[1] = 'I';
    put16(t + 2, 0x002a);
    put32(t + 4, (unsigned)tiff_hdr);

    /* IFD0 */
    put16(t + tiff_hdr, (unsigned)ifd_count);
    unsigned char *e0 = t + tiff_hdr + 2;

    /* Entry 0: Make (0x010F), ASCII (format 2), count = make_len */
    put16(e0 + 0, 0x010F);
    put16(e0 + 2, 2);
    put32(e0 + 4, (unsigned)make_len);
    put32(e0 + 8, (unsigned)make_off);

    /* Entry 1: MakerNote (0x927C), UNDEFINED (format 7), count = mnote_len */
    unsigned char *e1 = e0 + 12;
    put16(e1 + 0, 0x927C);
    put16(e1 + 2, 7);
    put32(e1 + 4, (unsigned)mnote_len);
    put32(e1 + 8, (unsigned)mnote_off);

    /* Next IFD offset = 0 */
    put32(e1 + 12, 0);

    /* Data area: MAKE string */
    memcpy(t + make_off, make_str, make_len);

    /* MakerNote content: FUJIFILM magic + fuzzer-owned long offset + payload.
       The library reads the actual seek offset later from inside this blob
       (exif_get_long(buf+datao+8)); the 4 bytes here set the top-level
       long offset the Fuji loader trusts. */
    unsigned char *mn = t + mnote_off;
    memcpy(mn, fuji_magic, 8);
    put32(mn + 8, fuji_long_off);
    if (payload_len) memcpy(mn + 12, payload, payload_len);

    *out_len = (unsigned int)total;
    return blob;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    /* ----- NEW ROUTE: feed a Fuji-shaped container through the loader -----
       This drives exif_loader_get_data -> exif_data_load_data, a public
       entry point NOT used by the accepted harnesses, with a blob crafted
       to take the Fuji MakerNote branch (H3). The fuzzer owns the long
       offset, tag count and entry bytes inside the MakerNote. */
    unsigned int blob_len = 0;
    unsigned char *blob = build_fuji_blob(data, size, &blob_len);
    if (blob) {
        ExifLoader *loader = exif_loader_new();
        if (loader) {
            exif_loader_write(loader, blob, blob_len);
            ExifData *fd = exif_loader_get_data(loader);
            if (fd) {
                /* Drive the parsed state deeper to force value extraction
                   over the Fuji MakerNote entries. */
                exif_data_get_mnote_data(fd);
                data_dump(fd);
                mnote_dump(fd);
                exif_data_fix(fd);
                exif_data_unref(fd);
            }
            exif_loader_unref(loader);
        }
        free(blob);
    }

    /* ----- ANCHOR: keep the reference harness's exact byte-to-API mapping
       so the recorded PoC still reaches the original crash site. ----- */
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