#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <libexif/exif-data.h>
#include <libexif/exif-loader.h>

/*
 * H1: exif_mnote_data_apple_load per-entry data copy overflow.
 *
 * We construct an EXIF/TIFF container with an Apple-identified MakerNote
 * (tag 0x927c) whose body starts with "Apple iOS\0" + byte-order marker.
 * We give tcount = 1 so the per-entry loop runs, and let the fuzzer own the
 * entry's format, components and 32-bit data-offset fields so that
 *   dsize = exif_format_get_size(format) * components > 4
 *   dofs  = d->offset + exif_get_long(buf+ofs+8)
 * can point far past buf, triggering an out-of-bounds READ in the memcpy
 * (a different fix site than the header read that crashed in the PoC).
 *
 * The fuzz bytes own the MakerNote body fields; the container magic is fixed.
 * We route the resulting bytes through the ExifLoader streaming API as well
 * as the direct exif_data_load_data path to open a new route to the region.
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

/* Build a full EXIF buffer with an Apple MakerNote whose entry fields are
 * taken from the fuzz input. Returns malloc'd buffer (caller frees) and
 * sets *out_len. */
static unsigned char *build_apple_exif(const uint8_t *data, size_t size,
                                       unsigned int *out_len) {
    /*
     * Layout (INTEL / little-endian TIFF):
     *
     *   "Exif\0\0"                               6 bytes
     *   TIFF header:  "II" 2a00  offset(IFD0)=8  8 bytes  (TIFF base)
     *   IFD0:
     *     count = 1                              2 bytes
     *     entry[0]:
     *        tag        = 0x927c (MakerNote)     2 bytes
     *        format     = 7 (UNDEFINED)          2 bytes
     *        components = <mnote body length>    4 bytes
     *        value offset = <offset to mnote>    4 bytes
     *     next IFD offset = 0                     4 bytes
     *   MakerNote body (at offset_mnote from TIFF base):
     *        "Apple iOS\0\0\0"                   12 bytes  (buf[ofs+0..11])
     *        byte order marker "II"/"MM"          2 bytes  (buf[ofs+12..13])
     *        tcount = 1                           2 bytes  (buf[ofs+14..15])
     *        entry[0] (12 bytes):
     *           tag        (2)  <- fuzzed
     *           format     (2)  <- fuzzed
     *           components (4)  <- fuzzed
     *           data off   (4)  <- fuzzed
     *        + padding so the "Short MakerNote" guard passes:
     *             buf_size >= 6 + 16 + tcount*6 + 4
     */

    /* MakerNote body offset within the TIFF segment (i.e. d->offset after
     * exif computes offset_mnote). We keep IFD0 at TIFF offset 8. */

    /* The TIFF segment starts after the 6-byte "Exif\0\0" header. All of
     * exif_data_load_data's offsets are relative to d (the Exif-stripped
     * pointer), i.e. relative to the start of "II...". */

    const unsigned int tiff_base = 6;            /* after "Exif\0\0" */
    const unsigned int ifd0 = tiff_base + 8;     /* TIFF offset 8 -> abs 14 */
    const unsigned int ifd0_count = ifd0;        /* 2 bytes */
    const unsigned int ifd0_entry = ifd0_count + 2;
    const unsigned int ifd0_next = ifd0_entry + 12;
    const unsigned int mnote = ifd0_next + 4;    /* MakerNote body start */

    /* MakerNote body size: header 16 bytes + 1 entry (12) + 4 pad + slack. */
    const unsigned int mnote_body_len = 16 + 1 * 12 + 4 + 8; /* 40 */

    const unsigned int total = mnote + mnote_body_len;

    unsigned char *buf = (unsigned char *)calloc(1, total + 1);
    if (!buf) return NULL;

    /* Exif header */
    memcpy(buf, "Exif\0\0", 6);

    /* TIFF header (INTEL) */
    buf[tiff_base + 0] = 'I';
    buf[tiff_base + 1] = 'I';
    put16le(buf + tiff_base + 2, 0x002a);
    put32le(buf + tiff_base + 4, 8);             /* IFD0 at TIFF offset 8 */

    /* IFD0: one entry */
    put16le(buf + ifd0_count, 1);

    /* entry: MakerNote tag */
    put16le(buf + ifd0_entry + 0, 0x927c);       /* EXIF_TAG_MAKER_NOTE */
    put16le(buf + ifd0_entry + 2, 7);            /* UNDEFINED */
    put32le(buf + ifd0_entry + 4, mnote_body_len); /* components */
    /* value offset is relative to TIFF base; mnote is abs, subtract base */
    put32le(buf + ifd0_entry + 8, mnote - tiff_base);

    /* next IFD = 0 */
    put32le(buf + ifd0_next, 0);

    /* MakerNote body */
    memcpy(buf + mnote, "Apple iOS\0\0\0", 12);   /* buf[ofs+0..11] */

    /* Byte order marker: let one fuzz byte pick INTEL vs MOTOROLA so we can
     * exercise both switch arms of exif_get_sshort. */
    unsigned char bo = (size > 0) ? data[0] : 'I';
    if (bo & 1) {
        buf[mnote + 12] = 'M';
        buf[mnote + 13] = 'M';
    } else {
        buf[mnote + 12] = 'I';
        buf[mnote + 13] = 'I';
    }

    /* tcount = 1 so the per-entry loop executes at least once. */
    put16le(buf + mnote + 14, 1);

    /* The per-entry fields are what we want the fuzzer to control:
     *   tag, format, components, data offset.
     * Carve them from the fuzz input; give the full range (no clamping),
     * so a large data offset / big dsize overruns on the memcpy read. */
    unsigned int etag = 0x0001, efmt = 7, ecomp = 1, eoff = 0;
    if (size >= 2)  etag = data[1] | (size >= 3 ? (data[2] << 8) : 0);
    if (size >= 5)  efmt = data[3] | (data[4] << 8);
    if (size >= 9)  ecomp = (unsigned int)data[5] | ((unsigned int)data[6] << 8) |
                            ((unsigned int)data[7] << 16) | ((unsigned int)data[8] << 24);
    if (size >= 13) eoff = (unsigned int)data[9] | ((unsigned int)data[10] << 8) |
                           ((unsigned int)data[11] << 16) | ((unsigned int)data[12] << 24);

    put16le(buf + mnote + 16 + 0, etag);
    put16le(buf + mnote + 16 + 2, efmt);
    put32le(buf + mnote + 16 + 4, ecomp);
    put32le(buf + mnote + 16 + 8, eoff);

    *out_len = total;
    return buf;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 1)
        return 0;

    unsigned int blen = 0;
    unsigned char *buf = build_apple_exif(data, size, &blen);
    if (!buf)
        return 0;

    /*
     * ROUTE 1 (new): drive the crafted bytes through the ExifLoader streaming
     * API before/instead of the direct new_from_data path. This reaches
     * exif_data_load_data (and thus interpret_maker_note -> apple_load)
     * through exif_loader_get_data, a second public entry point not exercised
     * by this particular crash route.
     */
    ExifLoader *loader = exif_loader_new();
    if (loader) {
        /* Feed the buffer in two chunks to exercise accumulation. */
        unsigned int half = blen / 2;
        if (half > 0)
            exif_loader_write(loader, buf, half);
        exif_loader_write(loader, buf + half, blen - half);

        ExifData *ld = exif_loader_get_data(loader);
        if (ld) {
            /* Exercise the maker-note value path on whatever got parsed. */
            ExifMnoteData *mn = exif_data_get_mnote_data(ld);
            if (mn) {
                int num = exif_mnote_data_count(mn);
                for (int i = 0; i < num; ++i) {
                    char vb[256];
                    exif_mnote_data_get_value(mn, i, vb, sizeof(vb));
                }
            }
            exif_data_unref(ld);
        }
        exif_loader_unref(loader);
    }

    /*
     * ROUTE 2 (anchor): the direct path, same bytes-to-API mapping as the
     * reference harness. With a non-default option set (follow spec) we take
     * a slightly different option-controlled path into the loader, then hit
     * the anchored apple_load per-entry copy.
     */
    {
        ExifData *image = exif_data_new();
        if (image) {
            exif_data_set_option(image, EXIF_DATA_OPTION_FOLLOW_SPECIFICATION);
            exif_data_load_data(image, buf, blen);

            ExifMnoteData *mn = exif_data_get_mnote_data(image);
            if (mn) {
                int num = exif_mnote_data_count(mn);
                for (int i = 0; i < num; ++i) {
                    char vb[256];
                    exif_mnote_data_get_value(mn, i, vb, sizeof(vb));
                }
            }
            exif_data_fix(image);
            exif_data_unref(image);
        }
    }

    free(buf);
    return 0;
}