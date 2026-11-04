#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <libexif/exif-data.h>
#include <libexif/exif-loader.h>

/*
 * H2: exif_mnote_data_canon_load.
 *
 * Root cause (shared with the Apple PoC): a vendor MakerNote loader trusts the
 * tag count and per-entry format/components/offset fields read straight from
 * the MakerNote bytes, then uses those to drive reads/copies without fully
 * validating that the computed per-entry regions stay inside buf_size.
 *
 * To reach exif_mnote_data_canon_load we must:
 *   1) present a valid Exif/TIFF container so exif_data_load_data parses it,
 *   2) carry an IFD0 with a MAKE tag whose string matches Canon's identify
 *      heuristic ("Canon"), and
 *   3) carry a MakerNote tag (0x927C) whose payload is a Canon-style IFD
 *      (16-bit tag count, then 12-byte entries).
 *
 * exif_mnote_data_canon_identify checks that the camera make begins with
 * "Canon". interpret_maker_note then builds a Canon mnote and calls
 * exif_mnote_data_canon_load on the MakerNote bytes, with n->offset set from
 * the MakerNote entry's position in the file.
 *
 * We build the container with fixed magic/header bytes and splice the fuzzer's
 * bytes into the Canon MakerNote IFD body (count + entries), so libFuzzer owns
 * the controlling fields (tag count, format, components, data offset) without
 * clamping them to safe values.
 */

/* Build a little-endian Exif/TIFF blob and run it through the public API. */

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

static void run_blob(const unsigned char *blob, unsigned int blen) {
    ExifData *image = exif_data_new_from_data(blob, blen);
    if (!image)
        return;

    /* Drive the parsed state deeper: force MakerNote interpretation and value
       extraction, mirroring (and extending) the reference harness. */
    ExifMnoteData *mn = exif_data_get_mnote_data(image);
    if (mn) {
        int num = exif_mnote_data_count(mn);
        for (int i = 0; i < num; ++i) {
            char vbuf[256];
            /* Canon value-extraction path: exercises the consumer-side
               siblings too (mnote_canon_entry_get_value). */
            exif_mnote_data_get_value(mn, i, vbuf, sizeof(vbuf));
        }
    }

    exif_data_unref(image);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    /* Layout we emit (all little-endian / "II"):
     *
     *   [0..5]   Exif header "Exif\0\0"
     *   TIFF starts here (this is the base for all IFD/offset values):
     *   [+0..1]  "II"
     *   [+2..3]  0x002a
     *   [+4..7]  offset of IFD0 (= 8)
     *   IFD0 @ TIFF+8:
     *     count = 2
     *     entry[0]: MAKE (0x010F), ASCII, components=N, data offset -> "Canon\0"
     *     entry[1]: MAKER_NOTE (0x927C), UNDEFINED, components=mnlen, offset ->
     *               Canon MakerNote IFD body
     *     next IFD offset = 0
     *   MAKE string data
     *   MakerNote (Canon IFD) body <- fuzzer-controlled
     */

    static const char kMake[] = "Canon"; /* identify heuristic */
    const unsigned int make_len = (unsigned int)sizeof(kMake); /* incl NUL */

    /* The MakerNote body is the fuzzer's playground. Minimum sane body is
       2 bytes (count) but we let it be whatever the fuzzer supplies. */
    const unsigned int mn_len = (unsigned int)size;

    /* Compute TIFF-relative layout. */
    const unsigned int tiff_header = 8;         /* II,0x2a,ifd0off */
    const unsigned int ifd0_off = 8;            /* IFD0 right after header */
    const unsigned int ifd0_count = 2;
    const unsigned int ifd0_bytes = 2 + ifd0_count * 12 + 4;

    const unsigned int make_data_off = ifd0_off + ifd0_bytes; /* TIFF-rel */
    const unsigned int mn_data_off = make_data_off + make_len; /* TIFF-rel */

    const unsigned int tiff_size = mn_data_off + mn_len;
    const unsigned int total = 6 /*Exif hdr*/ + tiff_size;

    /* Sanity bound to keep per-input work small. */
    if (total > (1u << 20))
        return 0;

    unsigned char *blob = (unsigned char *)malloc(total ? total : 1);
    if (!blob)
        return 0;
    memset(blob, 0, total);

    unsigned int p = 0;

    /* Exif header. */
    memcpy(blob + p, "Exif\0\0", 6);
    p += 6;

    unsigned char *tiff = blob + p; /* base for all offsets */

    /* TIFF header. */
    memcpy(tiff + 0, "II", 2);
    put16le(tiff + 2, 0x002a);
    put32le(tiff + 4, ifd0_off);

    /* IFD0. */
    unsigned char *ifd0 = tiff + ifd0_off;
    put16le(ifd0 + 0, ifd0_count);

    /* entry[0]: MAKE = 0x010F, ASCII (type 2), count=make_len, data offset. */
    {
        unsigned char *e = ifd0 + 2 + 0 * 12;
        put16le(e + 0, 0x010F);          /* tag MAKE */
        put16le(e + 2, 2);               /* format ASCII */
        put32le(e + 4, make_len);        /* components */
        put32le(e + 8, make_data_off);   /* value offset (TIFF-rel) */
    }

    /* entry[1]: MAKER_NOTE = 0x927C, UNDEFINED (type 7), count=mn_len, off. */
    {
        unsigned char *e = ifd0 + 2 + 1 * 12;
        put16le(e + 0, 0x927C);          /* tag MAKER_NOTE */
        put16le(e + 2, 7);               /* format UNDEFINED */
        put32le(e + 4, mn_len);          /* components (= byte length) */
        put32le(e + 8, mn_data_off);     /* value offset (TIFF-rel) */
    }

    /* next IFD offset = 0. */
    put32le(ifd0 + 2 + ifd0_count * 12, 0);

    /* MAKE string data. */
    memcpy(tiff + make_data_off, kMake, make_len);

    /* MakerNote body = raw fuzz bytes (Canon IFD: count then 12-byte entries).
       The fuzzer owns the tag count and every entry field here, including
       format/components (-> sizes) and offsets, which is exactly the
       untrusted-length surface of exif_mnote_data_canon_load. */
    if (mn_len)
        memcpy(tiff + mn_data_off, data, mn_len);

    run_blob(blob, total);

    free(blob);
    return 0;
}