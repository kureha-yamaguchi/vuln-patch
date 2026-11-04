#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <libexif/exif-data.h>
#include <libexif/exif-loader.h>

/* Little-endian stores */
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
 * Build an Exif blob whose MakerNote is Fuji-identified, splicing fuzz bytes
 * into the MakerNote's internal IFD-offset / tag-count / entry regions, which
 * exif_mnote_data_fuji_load() trusts.
 *
 * Layout (all little-endian "II"):
 *   [0..5]   "Exif\0\0"
 *   [6..13]  TIFF header: "II" 0x2a00 <IFD0 offset = 8>
 *   IFD0 at file-offset 6+8 = 14:
 *       count = 2 entries
 *       entry A: MAKE (0x010f) ASCII, components=9, value-offset -> "FUJIFILM\0"
 *       entry B: MAKER_NOTE (0x927c) UNDEFINED, components=makernote_len,
 *                value-offset -> makernote blob
 *       next-IFD = 0
 *   "FUJIFILM\0" string somewhere
 *   MakerNote blob: "FUJIFILM" + 4-byte internal offset + fuzz-owned body
 */
static unsigned char *build_fuji_exif(const uint8_t *data, size_t size,
                                      unsigned int *out_len) {
    /* We let the fuzzer own the MakerNote body. Reserve a modest size. */
    const size_t MN_HDR = 8;          /* "FUJIFILM" */
    const size_t MN_OFF = 4;          /* internal IFD offset (fuzzer-owned) */
    /* MakerNote body consumes remaining fuzz bytes (cap for speed). */
    size_t body = size;
    if (body > 2048) body = 2048;
    size_t mn_len = MN_HDR + MN_OFF + body;
    if (mn_len < MN_HDR + MN_OFF) return NULL;

    /* TIFF area layout (relative to position after "Exif\0\0", i.e. tiff base) */
    /* tiff base = file offset 6 */
    const unsigned int make_str_len = 9; /* "FUJIFILM\0" */

    /* Compute offsets within the TIFF block */
    unsigned int tiff_ifd0 = 8;                 /* IFD0 at tiff+8 */
    unsigned int ifd0_count = 2;
    unsigned int ifd0_size = 2 + ifd0_count * 12 + 4; /* count + entries + next */
    unsigned int make_off = tiff_ifd0 + ifd0_size;    /* "FUJIFILM\0" */
    unsigned int mn_off = make_off + make_str_len;    /* MakerNote blob */
    unsigned int tiff_total = mn_off + (unsigned int)mn_len;

    unsigned int total = 6 + tiff_total;
    unsigned char *buf = (unsigned char *)malloc(total);
    if (!buf) return NULL;
    memset(buf, 0, total);

    /* Exif header */
    memcpy(buf, "Exif\0\0", 6);
    unsigned char *tiff = buf + 6;

    /* TIFF header (little-endian) */
    tiff[0] = 'I'; tiff[1] = 'I';
    put16(tiff + 2, 0x002a);
    put32(tiff + 4, tiff_ifd0);

    /* IFD0 */
    unsigned char *ifd0 = tiff + tiff_ifd0;
    put16(ifd0, (uint16_t)ifd0_count);

    /* Entry A: MAKE (0x010f), ASCII (2), count=9, value-offset -> make_off */
    unsigned char *eA = ifd0 + 2;
    put16(eA + 0, 0x010f);
    put16(eA + 2, 2);              /* ASCII */
    put32(eA + 4, make_str_len);
    put32(eA + 8, make_off);

    /* Entry B: MAKER_NOTE (0x927c), UNDEFINED (7), count=mn_len, offset mn_off */
    unsigned char *eB = ifd0 + 2 + 12;
    put16(eB + 0, 0x927c);
    put16(eB + 2, 7);             /* UNDEFINED */
    put32(eB + 4, (uint32_t)mn_len);
    put32(eB + 8, mn_off);

    /* next IFD = 0 */
    put32(ifd0 + 2 + 24, 0);

    /* MAKE string */
    memcpy(tiff + make_off, "FUJIFILM\0", make_str_len);

    /* MakerNote blob */
    unsigned char *mn = tiff + mn_off;
    memcpy(mn, "FUJIFILM", 8);

    /*
     * mn[8..11]: the 4-byte region the loader reads as the internal IFD
     * offset. In exif_mnote_data_fuji_load, datao = 6 + n->offset, then
     * datao += exif_get_long(buf + datao + 8). n->offset is the MakerNote's
     * position; the library passes the whole Exif blob as buf. We hand the
     * fuzzer control of these 4 bytes so it can push datao arbitrarily.
     */
    if (body >= 4) {
        /* Fuzzer owns the internal offset directly from its first 4 bytes. */
        mn[8] = data[0];
        mn[9] = data[1];
        mn[10] = data[2];
        mn[11] = data[3];
    } else {
        put32(mn + 8, 0);
    }

    /* Rest of MakerNote body = fuzz bytes (tag count, entries, data regions). */
    if (body > 0) {
        size_t copy = body;
        memcpy(mn + MN_HDR + MN_OFF, data, copy);
    }

    *out_len = total;
    return buf;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 4) return 0;

    unsigned int blob_len = 0;
    unsigned char *blob = build_fuji_exif(data, size, &blob_len);
    if (!blob) return 0;

    /*
     * ROUTE 1 (NEW): drive the same bytes through exif_loader_get_data(),
     * a public entry point into exif_data_load_data() that no accepted
     * harness exercises. This reaches interpret_maker_note() ->
     * exif_mnote_data_fuji_load() via a different caller than
     * exif_data_new_from_data().
     */
    ExifLoader *loader = exif_loader_new();
    if (loader) {
        exif_loader_write(loader, blob, blob_len);
        ExifData *ld = exif_loader_get_data(loader);
        if (ld) {
            /* Force the MakerNote to be parsed and its values extracted,
             * driving mnote_fuji_entry_get_value on parsed entries. */
            ExifMnoteData *mn = exif_data_get_mnote_data(ld);
            if (mn) {
                int num = exif_mnote_data_count(mn);
                for (int i = 0; i < num; ++i) {
                    char vb[1024];
                    exif_mnote_data_get_value(mn, i, vb, sizeof(vb));
                }
            }
            exif_data_unref(ld);
        }
        exif_loader_unref(loader);
    }

    /*
     * ROUTE 2 (anchor): also drive the same blob through the original
     * public entry point so the recorded-PoC bytes-to-API mapping is
     * preserved and the Fuji load path is reached directly.
     */
    ExifData *image = exif_data_new_from_data(blob, blob_len);
    if (image) {
        ExifMnoteData *mn = exif_data_get_mnote_data(image);
        if (mn) {
            int num = exif_mnote_data_count(mn);
            for (int i = 0; i < num; ++i) {
                char vb[1024];
                exif_mnote_data_get_value(mn, i, vb, sizeof(vb));
            }
        }
        exif_data_unref(image);
    }

    free(blob);
    return 0;
}