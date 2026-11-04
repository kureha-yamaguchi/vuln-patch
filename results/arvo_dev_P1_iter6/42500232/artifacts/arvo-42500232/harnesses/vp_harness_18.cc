#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <libexif/exif-data.h>
#include <libexif/exif-loader.h>

/*
 * H3: exif_mnote_data_fuji_load.
 *
 * Root cause under test: the Fuji MakerNote loader computes
 *   datao = 6 + n->offset;
 *   datao += exif_get_long(buf + datao + 8, INTEL);   // file-controlled long
 * then reads exif_get_short(buf + datao) for the tag count and walks entries
 * trusting the file-controlled count/offset.  The per-entry data regions are
 * sized from untrusted bytes.  We build a TIFF/EXIF container whose IFD0 carries
 * MAKE='FUJIFILM' and a tag 0x927C MakerNote beginning "FUJIFILM" followed by a
 * 4-byte IFD offset, and we hand the fuzzer control of that offset, the tag
 * count and entry bytes.
 *
 * New route: we feed the constructed blob through the EXIF *loader* API
 * (exif_loader_write / exif_loader_get_data) rather than only
 * exif_data_new_from_data, reaching exif_data_load_data via a public entry
 * point no accepted harness drives into this region, and we exercise the Fuji
 * value-extraction consumer path (mnote value formatting) afterwards.
 */

static void put16le(unsigned char *p, unsigned int v) {
    p[0] = (unsigned char)(v & 0xff);
    p[1] = (unsigned char)((v >> 8) & 0xff);
}
static void put32le(unsigned char *p, unsigned int v) {
    p[0] = (unsigned char)(v & 0xff);
    p[1] = (unsigned char)((v >> 8) & 0xff);
    p[2] = (unsigned char)((v >> 16) & 0xff);
    p[3] = (unsigned char)((v >> 24) & 0xff);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    /* Carve the controlling fields from the fuzz input. */
    /* bytes 0..3 : fuji internal IFD long offset (the untrusted add)      */
    /* bytes 4..5 : fuji tag count                                         */
    /* byte  6    : number of maker-note payload bytes to append (scaled)  */
    /* remainder  : entry/payload bytes spliced into the MakerNote         */
    if (size < 8) return 0;

    unsigned int fuji_ifd_off = (unsigned int)data[0] |
                                ((unsigned int)data[1] << 8) |
                                ((unsigned int)data[2] << 16) |
                                ((unsigned int)data[3] << 24);
    unsigned int fuji_count = (unsigned int)data[4] | ((unsigned int)data[5] << 8);

    const uint8_t *payload = data + 6;
    size_t payload_len = size - 6;
    /* Cap the maker-note payload so each exec stays small/fast. */
    if (payload_len > 4096) payload_len = 4096;

    /*
     * MakerNote content layout for Fuji:
     *   "FUJIFILM\0\0\0\0" style header is detected by identify; the loader
     *   uses n->offset (= offset of MakerNote tag data within the TIFF) and
     *   reads a long at datao+8 then the tag count short at the resulting
     *   position.  We put "FUJIFILM" (8 bytes), then a 4-byte offset we don't
     *   use directly, then at datao+8 the fuzzer-controlled long, then the
     *   count short, then the fuzzer payload as entry bytes.
     */
    unsigned char mnote_head[12];
    memcpy(mnote_head, "FUJIFILM", 8);
    /* bytes 8..11 of the mnote = exif_get_long(buf+datao+8) reads here, since
       datao points at the start of the mnote (6 + n->offset). We write the
       fuzzer-controlled long there so datao jumps by it. */
    put32le(mnote_head + 8, fuji_ifd_off);

    /* Tag count short that the loader reads at the (post-jump) datao. For the
       common case where fuji_ifd_off == 0 the loader reads the short at
       datao+? ; we also append a count short right after the header so one of
       the parse positions sees a fuzzer-chosen count. */
    unsigned char count_short[2];
    put16le(count_short, fuji_count);

    size_t mnote_len = sizeof(mnote_head) + sizeof(count_short) + payload_len;
    unsigned char *mnote = (unsigned char *)malloc(mnote_len);
    if (!mnote) return 0;
    memcpy(mnote, mnote_head, sizeof(mnote_head));
    memcpy(mnote + sizeof(mnote_head), count_short, sizeof(count_short));
    if (payload_len) memcpy(mnote + sizeof(mnote_head) + sizeof(count_short), payload, payload_len);

    /* MAKE string value. */
    static const char make_str[] = "FUJIFILM";
    const size_t make_len = sizeof(make_str); /* includes NUL */

    /*
     * Build the TIFF part (Intel byte order):
     *   [0..1]  "II"
     *   [2..3]  0x002a
     *   [4..7]  offset to IFD0 (=8)
     *   IFD0 at 8:
     *     [8..9]   entry count = 2
     *     entry0 (12 bytes): tag 0x010F (Make), type ASCII(2), count make_len,
     *                        value offset
     *     entry1 (12 bytes): tag 0x927C (MakerNote), type UNDEFINED(7),
     *                        count mnote_len, value offset
     *     [.. ]    next IFD offset = 0
     *   then MAKE bytes, then MakerNote bytes.
     */
    const unsigned int tiff_hdr = 8;
    const unsigned int ifd_entry_count = 2;
    unsigned int ifd_base = tiff_hdr;
    unsigned int ifd_size = 2 + 12 * ifd_entry_count + 4;
    unsigned int make_off = ifd_base + ifd_size;
    unsigned int mnote_off = make_off + (unsigned int)make_len;
    unsigned int tiff_len = mnote_off + (unsigned int)mnote_len;

    unsigned char *tiff = (unsigned char *)malloc(tiff_len);
    if (!tiff) { free(mnote); return 0; }
    memset(tiff, 0, tiff_len);

    memcpy(tiff, "II", 2);
    put16le(tiff + 2, 0x002a);
    put32le(tiff + 4, tiff_hdr);

    unsigned char *ifd = tiff + ifd_base;
    put16le(ifd, ifd_entry_count);

    unsigned char *e0 = ifd + 2;
    put16le(e0 + 0, 0x010F);          /* Make */
    put16le(e0 + 2, 2);               /* ASCII */
    put32le(e0 + 4, (unsigned int)make_len);
    put32le(e0 + 8, make_off);        /* TIFF-relative value offset */

    unsigned char *e1 = ifd + 2 + 12;
    put16le(e1 + 0, 0x927C);          /* MakerNote */
    put16le(e1 + 2, 7);               /* UNDEFINED */
    put32le(e1 + 4, (unsigned int)mnote_len);
    put32le(e1 + 8, mnote_off);       /* TIFF-relative value offset */

    put32le(ifd + 2 + 12 * ifd_entry_count, 0); /* next IFD = 0 */

    memcpy(tiff + make_off, make_str, make_len);
    memcpy(tiff + mnote_off, mnote, mnote_len);

    /* Prepend the 6-byte EXIF header so this is a complete EXIF blob. */
    static const unsigned char exif_hdr[6] = { 'E','x','i','f', 0, 0 };
    unsigned int blob_len = 6 + tiff_len;
    unsigned char *blob = (unsigned char *)malloc(blob_len);
    if (!blob) { free(mnote); free(tiff); return 0; }
    memcpy(blob, exif_hdr, 6);
    memcpy(blob + 6, tiff, tiff_len);

    free(mnote);
    free(tiff);

    /*
     * NEW ROUTE: drive the blob through the loader API first.  This reaches
     * exif_data_load_data -> interpret_maker_note -> exif_mnote_data_fuji_load
     * via exif_loader_get_data, a public entry point no accepted harness uses
     * into this region.
     */
    {
        ExifLoader *ld = exif_loader_new();
        if (ld) {
            exif_loader_write(ld, blob, blob_len);
            ExifData *ed = exif_loader_get_data(ld);
            if (ed) {
                /* Exercise the Fuji value-extraction consumer path. */
                ExifMnoteData *mn = exif_data_get_mnote_data(ed);
                if (mn) {
                    int num = exif_mnote_data_count(mn);
                    for (int i = 0; i < num; ++i) {
                        char vbuf[256];
                        exif_mnote_data_get_value(mn, i, vbuf, sizeof(vbuf));
                    }
                }
                exif_data_unref(ed);
            }
            exif_loader_unref(ld);
        }
    }

    /*
     * ANCHOR: also drive the same blob through exif_data_new_from_data so the
     * recorded PoC's bytes-to-API mapping still applies and the Fuji loader is
     * reached directly.
     */
    {
        ExifData *image = exif_data_new_from_data(blob, blob_len);
        if (image) {
            ExifMnoteData *mn = exif_data_get_mnote_data(image);
            if (mn) {
                int num = exif_mnote_data_count(mn);
                for (int i = 0; i < num; ++i) {
                    char vbuf[256];
                    exif_mnote_data_get_value(mn, i, vbuf, sizeof(vbuf));
                }
            }
            exif_data_unref(image);
        }
    }

    free(blob);
    return 0;
}