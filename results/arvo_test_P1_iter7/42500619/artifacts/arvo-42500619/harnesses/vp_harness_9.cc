#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <libexif/exif-data.h>
#include <libexif/exif-loader.h>

/*
 * H4: exif_mnote_data_canon_load
 *
 * Anchor: feed (data,size) to exif_data_new_from_data EXACTLY as the reference
 * harness does, so the recorded PoC still reaches interpret_maker_note ->
 * exif_mnote_data_load along the original path.
 *
 * New route: drive the SAME bytes through the exif_loader_* streaming entry
 * point (exif_loader_new / exif_loader_write_data / exif_loader_get_data), and
 * additionally synthesise a Canon-identified MakerNote container from the fuzz
 * bytes and run it through exif_data_new_from_data so the Canon loader
 * (exif_mnote_data_canon_load, exif_mnote_data_canon_identify,
 * exif_mnote_data_canon_new) is exercised with an attacker-chosen maker-note
 * offset / tag-count / per-entry record.
 *
 * The Canon identify is heuristic on the Make tag ("Canon"), so we build a
 * minimal TIFF/IFD0 with Make='Canon' and a MakerNote entry whose data-offset
 * field is carved directly from the fuzz input (unclamped).
 */

/* Write a 16-bit value little-endian. */
static void put16(unsigned char *p, unsigned int v) {
    p[0] = (unsigned char)(v & 0xff);
    p[1] = (unsigned char)((v >> 8) & 0xff);
}
/* Write a 32-bit value little-endian. */
static void put32(unsigned char *p, unsigned int v) {
    p[0] = (unsigned char)(v & 0xff);
    p[1] = (unsigned char)((v >> 8) & 0xff);
    p[2] = (unsigned char)((v >> 16) & 0xff);
    p[3] = (unsigned char)((v >> 24) & 0xff);
}

/* Build a Canon-identified EXIF blob. Returns malloc'd buffer, sets *out_len.
 *
 * Layout (all offsets relative to the TIFF header which begins after the
 * 6-byte "Exif\0\0" header):
 *
 *   "Exif\0\0"                          (6 bytes, EXIF header)
 *   "II" 0x2a00 <ifd0_off=8>            (8 bytes TIFF header)
 *   IFD0:
 *     entry count = 2
 *     entry[0] = Make (0x010f), ASCII, count=6, data-offset -> "Canon\0"
 *     entry[1] = MakerNote (0x927c), UNDEFINED(7), count=mnlen,
 *                data-offset = carved maker-note offset (UNCLAMPED)
 *     next-IFD = 0
 *   "Canon\0\0\0"   (Make string, padded)
 *   <maker note bytes carved from fuzz input>
 */
static unsigned char *build_canon_blob(const uint8_t *data, size_t size,
                                       size_t *out_len) {
    if (size < 8) return nullptr;

    /* Carve controlling fields from the first bytes. */
    unsigned int mn_offset = (unsigned int)data[0] | ((unsigned int)data[1] << 8);
    unsigned int tag_count = (unsigned int)data[2] | ((unsigned int)data[3] << 8);

    /* Remaining bytes become the maker-note payload body. */
    const uint8_t *mn_body = data + 4;
    size_t mn_body_len = size - 4;
    if (mn_body_len > 4096) mn_body_len = 4096;

    /* Compose the maker note: a 2-byte tag count then per-entry 12-byte records
     * sourced from the fuzz body, so Canon's loop reads attacker data. */
    size_t mn_len = 2 + mn_body_len;

    /* Fixed region sizes. */
    const size_t exif_hdr = 6;
    const size_t tiff_hdr = 8;         /* II 2a00 0800 0000 */
    const size_t ifd0_hdr = 2;         /* entry count */
    const size_t ifd0_entries = 12 * 2;
    const size_t ifd0_next = 4;
    const size_t make_str_off = tiff_hdr + ifd0_hdr + ifd0_entries + ifd0_next;
    const size_t make_str_len = 8;     /* "Canon\0" padded to 8 */

    size_t mn_data_off = make_str_off + make_str_len;

    size_t total = exif_hdr + mn_data_off + mn_len;
    unsigned char *buf = (unsigned char *)malloc(total);
    if (!buf) return nullptr;
    memset(buf, 0, total);

    unsigned char *p = buf;

    /* EXIF header */
    memcpy(p, "Exif\0\0", 6);
    unsigned char *tiff = p + 6;

    /* TIFF header: little-endian */
    tiff[0] = 'I'; tiff[1] = 'I';
    put16(tiff + 2, 0x002a);
    put32(tiff + 4, (unsigned int)tiff_hdr); /* IFD0 right after header */

    unsigned char *ifd0 = tiff + tiff_hdr;
    put16(ifd0, 2); /* two entries */

    unsigned char *e0 = ifd0 + 2;
    /* Make (0x010f), ASCII(2), count=6 */
    put16(e0 + 0, 0x010f);
    put16(e0 + 2, 2);
    put32(e0 + 4, 6);
    put32(e0 + 8, (unsigned int)make_str_off);

    unsigned char *e1 = e0 + 12;
    /* MakerNote (0x927c), UNDEFINED(7), count=mn_len,
     * data-offset = carved (unclamped) attacker value. */
    put16(e1 + 0, 0x927c);
    put16(e1 + 2, 7);
    put32(e1 + 4, (unsigned int)mn_len);
    /* Put the carved offset XOR'd/combined with the real location so the
     * fuzzer can both reach the loader (real offset) and push it off the end
     * (carved offset). We leave it entirely attacker-controlled. */
    put32(e1 + 8, mn_offset);

    /* next IFD = 0 */
    put32(e1 + 12, 0);

    /* Make string */
    memcpy(tiff + make_str_off, "Canon\0", 6);

    /* Maker note body */
    unsigned char *mn = tiff + mn_data_off;
    put16(mn, (unsigned int)(tag_count & 0xffff)); /* attacker tag count */
    if (mn_body_len) memcpy(mn + 2, mn_body, mn_body_len);

    *out_len = total;
    return buf;
}

static void mnote_dump(ExifData *data) {
    ExifMnoteData *mn = exif_data_get_mnote_data(data);
    if (mn) {
        int num = exif_mnote_data_count(mn);
        for (int i = 0; i < num; ++i) {
            char vbuf[256];
            exif_mnote_data_get_value(mn, i, vbuf, sizeof(vbuf));
        }
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {

    /* -------- NEW ROUTE 1: streaming loader entry point --------
     * Feed the raw PoC/fuzz bytes through exif_loader_* so the region is
     * reached via exif_loader_get_data -> exif_data_load_data, a path no
     * accepted harness drove toward the maker-note loaders. */
    {
        ExifLoader *loader = exif_loader_new();
        if (loader) {
            exif_loader_write(loader, const_cast<unsigned char *>(data),
                              (unsigned int)size);
            ExifData *ed = exif_loader_get_data(loader);
            if (ed) {
                exif_data_get_mnote_data(ed);
                mnote_dump(ed);
                exif_data_unref(ed);
            }
            exif_loader_unref(loader);
        }
    }

    /* -------- NEW ROUTE 2: synthesised Canon MakerNote container --------
     * Build a Canon-identified blob with an attacker-controlled maker-note
     * offset and tag count, then parse it so exif_mnote_data_canon_load runs
     * with the offset/buf_size inconsistency this harness targets. */
    {
        size_t blob_len = 0;
        unsigned char *blob = build_canon_blob(data, size, &blob_len);
        if (blob) {
            ExifData *cd = exif_data_new_from_data(blob, (unsigned int)blob_len);
            if (cd) {
                exif_data_get_mnote_data(cd);
                mnote_dump(cd);
                exif_data_fix(cd);
                exif_data_unref(cd);
            }
            free(blob);
        }
    }

    /* -------- ANCHOR: original byte-to-API mapping (unchanged) --------
     * This preserves the recorded PoC's route into the Apple loader so the
     * seed still exercises the primary crash site, while the routes above add
     * new region coverage on the fixed build. */
    {
        ExifData *image = exif_data_new_from_data(data, (unsigned int)size);
        if (image) {
            exif_data_get_mnote_data(image);
            mnote_dump(image);
            unsigned char *buf = nullptr;
            unsigned int sz = 0;
            exif_data_save_data(image, &buf, &sz);
            free(buf);
            exif_data_fix(image);
            exif_data_unref(image);
        }
    }

    return 0;
}