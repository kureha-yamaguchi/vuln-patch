#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <libexif/exif-data.h>
#include <libexif/exif-loader.h>

/*
 * H3: exif_mnote_data_olympus_load.
 *
 * Root cause (shared with the Apple loader that crashed): the vendor
 * MakerNote loaders compute an interesting-data offset as 6 + n->offset,
 * where n->offset is a separately-supplied attacker value taken from the
 * IFD's MakerNote entry data offset, then trust that offset to be
 * consistent with buf_size while indexing buf[o2+6], buf[o2+6+1], etc.
 *
 * This harness builds an EXIF/TIFF/IFD0 container whose MakerNote entry is
 * tagged with an Olympus/Nikon-style header ("OLYMP"/"Nikon\0...") so that
 * interpret_maker_note dispatches to exif_mnote_data_olympus_load instead
 * of the Apple loader. The fuzzer owns the MakerNote data offset (which
 * becomes n->offset), the version/order bytes and the entry count, and we
 * give libFuzzer the full range of those fields so the olympus offset/
 * buf_size inconsistency can be driven directly.
 *
 * We route the SAME fuzz bytes in two ways:
 *   1. a constructed Olympus-dialect container through exif_data_new_from_data
 *      (the direct public parse path into the olympus loader), and
 *   2. the raw (data,size) through exif_loader_write / exif_loader_get_data
 *      (a public entry point not exercised by any accepted harness), which
 *      ultimately also calls exif_data_load_data -> interpret_maker_note.
 */

static void exercise(ExifData *ed) {
    if (!ed) return;
    /* Touch the parsed state the same way the reference harness does, so
     * the olympus loader's results actually get walked on the fixed build. */
    ExifMnoteData *mn = exif_data_get_mnote_data(ed);
    if (mn) {
        int num = exif_mnote_data_count(mn);
        for (int i = 0; i < num; ++i) {
            char vbuf[256];
            exif_mnote_data_get_value(mn, i, vbuf, sizeof(vbuf));
        }
    }
    unsigned char *obuf = nullptr;
    unsigned int osz = 0;
    exif_data_save_data(ed, &obuf, &osz);
    free(obuf);
    exif_data_fix(ed);
}

/* little-endian helpers for building the TIFF structure */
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

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    /* --- carve controlling fields from the fuzz input --- */
    if (size < 8) return 0;

    /* mnote_offset becomes the MakerNote entry's data offset; after IFD
     * parsing this is what olympus_load trusts as n->offset. Give the fuzzer
     * the whole 32-bit range so it can point o2 = 6 + n->offset anywhere. */
    unsigned int mnote_offset = ((unsigned)data[0]) | ((unsigned)data[1] << 8) |
                                ((unsigned)data[2] << 16) | ((unsigned)data[3] << 24);

    unsigned int dialect  = data[4];        /* selects olympus header flavour */
    unsigned int verbyte  = data[5];        /* olympus version / order byte   */
    unsigned int entrycnt = ((unsigned)data[6]) | ((unsigned)data[7] << 8);

    const uint8_t *payload = data + 8;
    size_t payload_size = size - 8;

    /* --- build an Olympus-dialect MakerNote body --- */
    /* body = 8-byte header + entries. We stuff the fuzz payload after the
     * header so mutated bytes flow into the entry/count region the loader
     * walks. */
    unsigned char hdr[8];
    switch (dialect & 3) {
        case 0: memcpy(hdr, "OLYMP\0\x01", 7); hdr[7] = (unsigned char)verbyte; break;
        case 1: memcpy(hdr, "SANYO\0\x01", 7); hdr[7] = (unsigned char)verbyte; break;
        case 2: memcpy(hdr, "EPSON\0\x01", 7); hdr[7] = (unsigned char)verbyte; break;
        default:
            /* Nikon: "Nikon\0" + version byte + one more byte */
            memcpy(hdr, "Nikon\0", 6);
            hdr[6] = (unsigned char)(verbyte ? verbyte : 1);
            hdr[7] = (unsigned char)(verbyte >> 8);
            break;
    }

    size_t mnote_body_size = sizeof(hdr) + payload_size;
    if (mnote_body_size > 0xffff) mnote_body_size = 0xffff;

    unsigned char *mnote = (unsigned char *)malloc(mnote_body_size);
    if (!mnote) return 0;
    memcpy(mnote, hdr, sizeof(hdr));
    memcpy(mnote + sizeof(hdr), payload, mnote_body_size - sizeof(hdr));
    /* Put an entry count derived from fuzz bytes at offset 8 (v1 layout). */
    if (mnote_body_size >= 10) put16(mnote + 8, entrycnt);

    /*
     * Build the enclosing EXIF container:
     *   "Exif\0\0"                           (6)
     *   TIFF header: "II" 2a 00, IFD0 off=8  (8)
     *   IFD0: 1 entry (MakerNote), next=0
     *   MakerNote data (the olympus body) at a known offset
     *
     * The MakerNote entry's value offset is set to mnote_offset (the
     * attacker-controlled field), independent of where we actually store
     * the body, so the olympus loader receives an offset that may be
     * inconsistent with the buffer length.
     */
    const unsigned exif_hdr = 6;
    const unsigned tiff_base = exif_hdr;      /* TIFF starts here */
    const unsigned ifd0_off = 8;              /* relative to tiff_base */
    const unsigned ifd0_abs = tiff_base + ifd0_off;

    /* IFD0: count(2) + 1*entry(12) + next(4) = 18 */
    const unsigned ifd0_size = 2 + 12 + 4;
    const unsigned mnote_data_abs = ifd0_abs + ifd0_size;

    size_t total = mnote_data_abs + mnote_body_size;
    if (total < mnote_data_abs) { free(mnote); return 0; } /* overflow guard */

    unsigned char *full = (unsigned char *)malloc(total);
    if (!full) { free(mnote); return 0; }
    memset(full, 0, total);

    /* EXIF header */
    memcpy(full, "Exif\0\0", 6);
    /* TIFF header */
    memcpy(full + tiff_base, "II", 2);
    put16(full + tiff_base + 2, 0x002a);
    put32(full + tiff_base + 4, ifd0_off);

    /* IFD0 */
    unsigned char *ifd = full + ifd0_abs;
    put16(ifd + 0, 1);                       /* entry count */
    /* entry: tag=0x927C (MakerNote), format=7 (UNDEFINED), count, offset */
    put16(ifd + 2, 0x927C);                  /* EXIF_TAG_MAKER_NOTE */
    put16(ifd + 4, 7);                       /* UNDEFINED */
    put32(ifd + 6, (unsigned)mnote_body_size);
    /* value offset is relative to TIFF base. Use the attacker-controlled
     * field so the loader's n->offset can be inconsistent with the buffer.
     * Default it to the real location so parsing reaches the loader, but
     * let the fuzzer override via mnote_offset's low bits.              */
    {
        unsigned val_off = mnote_data_abs - tiff_base;
        /* Blend in fuzz-controlled offset: if the fuzzer sets high bytes,
         * drive a crafted offset; otherwise fall back to the real one so
         * the olympus loader is actually reached first.                 */
        if (mnote_offset != 0) val_off = mnote_offset;
        put32(ifd + 8, val_off);
    }
    put32(ifd + 14, 0);                      /* next IFD = 0 */

    /* MakerNote body */
    memcpy(full + mnote_data_abs, mnote, mnote_body_size);
    free(mnote);

    /* --- Route 1: direct parse of the constructed olympus container --- */
    ExifData *ed1 = exif_data_new_from_data(full, (unsigned int)total);
    if (ed1) {
        exercise(ed1);
        exif_data_unref(ed1);
    }

    /* --- Route 2: public exif_loader path with the raw fuzz bytes --- */
    ExifLoader *loader = exif_loader_new();
    if (loader) {
        exif_loader_write(loader, full, (unsigned int)total);
        ExifData *ed2 = exif_loader_get_data(loader);
        if (ed2) {
            exercise(ed2);
            exif_data_unref(ed2);
        }
        exif_loader_unref(loader);
    }

    free(full);
    return 0;
}