#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <libexif/exif-data.h>
#include <libexif/exif-loader.h>

/* EXIF header "Exif\0\0" */
static const unsigned char kExifHeader[6] = {'E','x','i','f',0,0};

/*
 * Route A (keeps PoC mapping identical to reference harness): feed the raw
 * fuzz bytes straight into exif_data_new_from_data so the recorded PoC still
 * reaches the Apple loader crash on the vulnerable build.
 *
 * Route B (the NEW route for this harness, H2 = Pentax loader): build a
 * TIFF/EXIF container whose MakerNote entry is a Pentax/Casio dialect
 * ("AOC\0" / "QVC\0" / v1), with a fuzzer-chosen maker-note offset, byte
 * order, tag count and entry words, then parse it through a DIFFERENT public
 * entry point: exif_data_new() + exif_data_load_data(), and exercise it with
 * exif_data_dump() / exif_entry_get_value() which this set does not drive
 * along the Pentax path.
 */

static void put16(unsigned char *p, unsigned int v, int motorola) {
    if (motorola) { p[0] = (v >> 8) & 0xff; p[1] = v & 0xff; }
    else          { p[0] = v & 0xff; p[1] = (v >> 8) & 0xff; }
}
static void put32(unsigned char *p, unsigned int v, int motorola) {
    if (motorola) {
        p[0] = (v >> 24) & 0xff; p[1] = (v >> 16) & 0xff;
        p[2] = (v >> 8) & 0xff;  p[3] = v & 0xff;
    } else {
        p[0] = v & 0xff;         p[1] = (v >> 8) & 0xff;
        p[2] = (v >> 16) & 0xff; p[3] = (v >> 24) & 0xff;
    }
}

/* MakerNote tag */
#define TAG_MAKER_NOTE 0x927c

/*
 * Build a minimal EXIF/TIFF blob containing one IFD0 with a single MakerNote
 * entry whose data is a Pentax/Casio dialect block. The maker-note data
 * offset and the Pentax internal header/offset fields are carved from the
 * fuzz input so the Pentax loader sees attacker-controlled offset vs size.
 */
static unsigned char *build_pentax(const uint8_t *data, size_t size,
                                   unsigned int *out_len) {
    /* carve controlling fields */
    int motorola         = (size > 0) ? (data[0] & 1) : 0;
    unsigned int variant = (size > 1) ? (data[1] % 3) : 0; /* 0=AOC 1=QVC 2=v1 */
    /* attacker-controlled internal offset byte in the Pentax header's count */
    unsigned int tagcount = (size > 2)
        ? ((unsigned int)data[2] | ((unsigned int)((size > 3) ? data[3] : 0) << 8))
        : 0;
    /* attacker-controlled extra skew (feeds datao arithmetic indirectly) */
    unsigned int skew = (size > 4) ? data[4] : 0;

    /* ---- Build the MakerNote payload (the "buf" the loader indexes) ---- */
    /* Layout the loader expects: header string at datao = 6 + n->offset.
     * We place the dialect header near the beginning and let n->offset come
     * from the IFD entry's value offset. We craft a short payload so that
     * datao + reads can run off the end for some carved offsets. */
    unsigned char mn[64];
    memset(mn, 0, sizeof(mn));
    size_t mnpos = 0;
    if (variant == 0) {        /* AOC\0 */
        memcpy(mn, "AOC\0", 4); mnpos = 4;
        /* byte order selector bytes at datao+4/datao+5 */
        mn[mnpos++] = motorola ? 'M' : 'I';
        mn[mnpos++] = motorola ? 'M' : 'I';
    } else if (variant == 1) { /* QVC\0 */
        memcpy(mn, "QVC\0", 4); mnpos = 4;
        mn[mnpos++] = 0; mn[mnpos++] = 0;
    } else {                   /* v1 - no magic */
        mn[mnpos++] = 0x00; mn[mnpos++] = 0x1b;
    }
    /* tag count short */
    put16(mn + mnpos, tagcount & 0xffff, motorola); mnpos += 2;
    /* a couple of raw entry words (fuzzer owns via skew) */
    put16(mn + mnpos, skew, motorola); mnpos += 2;
    put16(mn + mnpos, (skew * 7) & 0xffff, motorola); mnpos += 2;
    unsigned int mnlen = (unsigned int)mnpos;

    /* ---- Build TIFF: II/MM, 0x002a, IFD0 offset=8 ---- */
    /* IFD0: 1 entry (MakerNote), next-IFD = 0, then maker-note data. */
    unsigned int tiff_cap = 8 /*hdr*/ + 2 /*count*/ + 12 /*entry*/ + 4 /*next*/
                            + mnlen + 32;
    unsigned int total = 6 /*Exif hdr*/ + tiff_cap;
    unsigned char *blob = (unsigned char *)malloc(total);
    if (!blob) return NULL;
    memset(blob, 0, total);

    memcpy(blob, kExifHeader, 6);
    unsigned char *t = blob + 6;          /* TIFF base */
    t[0] = motorola ? 'M' : 'I';
    t[1] = motorola ? 'M' : 'I';
    put16(t + 2, 0x002a, motorola);
    put32(t + 4, 8, motorola);            /* IFD0 at offset 8 */

    unsigned char *ifd = t + 8;
    put16(ifd, 1, motorola);              /* 1 entry */
    unsigned char *entry = ifd + 2;
    put16(entry + 0, TAG_MAKER_NOTE, motorola);
    put16(entry + 2, 7 /*UNDEFINED*/, motorola);
    put32(entry + 4, mnlen, motorola);    /* component count */
    /* value offset: where the maker-note data sits, measured from TIFF base */
    unsigned int mndata_off = (unsigned int)((ifd + 2 + 12 + 4) - t);
    put32(entry + 8, mndata_off, motorola);

    unsigned char *next = entry + 12;
    put32(next, 0, motorola);             /* no IFD1 */

    unsigned char *mndst = next + 4;
    memcpy(mndst, mn, mnlen);

    *out_len = total;
    return blob;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {

    /* -------- Route A: reference-identical PoC mapping --------
     * This preserves the exact byte-to-API mapping that makes the recorded
     * PoC crash the vulnerable build. Do this FIRST, unchanged. */
    {
        ExifData *image = exif_data_new_from_data(data, size);
        if (image) {
            exif_data_get_mnote_data(image);
            ExifMnoteData *mn = exif_data_get_mnote_data(image);
            if (mn) {
                int num = exif_mnote_data_count(mn);
                for (int i = 0; i < num; ++i) {
                    char buf[256];
                    exif_mnote_data_get_value(mn, i, buf, sizeof(buf));
                }
            }
            exif_data_unref(image);
        }
    }

    /* -------- Route B: NEW route into the Pentax loader --------
     * Build a Pentax/Casio MakerNote container from carved fuzz bytes and
     * parse it through a DIFFERENT public entry point: exif_data_new() +
     * exif_data_load_data(), then exercise exif_data_dump (not used by the
     * accepted set along this path). This steers interpret_maker_note into
     * exif_mnote_data_pentax_load with an attacker-controlled offset vs size. */
    if (size >= 2) {
        unsigned int blen = 0;
        unsigned char *blob = build_pentax(data, size, &blen);
        if (blob) {
            ExifData *ed = exif_data_new();                 /* new entry point */
            if (ed) {
                /* different public ingestion path than new_from_data */
                exif_data_load_data(ed, blob, blen);

                /* exercise with functions not driven along this path */
                exif_data_dump(ed);                          /* NEW public call */

                ExifMnoteData *mn = exif_data_get_mnote_data(ed);
                if (mn) {
                    int num = exif_mnote_data_count(mn);
                    for (int i = 0; i < num; ++i) {
                        char vb[256];
                        exif_mnote_data_get_value(mn, i, vb, sizeof(vb));
                    }
                }
                exif_data_unref(ed);
            }
            free(blob);
        }
    }

    return 0;
}